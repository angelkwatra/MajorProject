import asyncio
import json
import os
from pathlib import Path
from typing import Optional
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from app.services.detection_service import DetectionService
from app.services.ingestion_service import CloudTrailIngestionService
from app.services.storage_service import StorageService
from app.services.stream_service import EventStreamManager

router = APIRouter()

MODEL_PATH = os.path.join(os.path.dirname(__file__), "../../models/isolation_forest.joblib")
EVAL_REPORT_PATH = Path(__file__).resolve().parents[2] / "data" / "evaluation_report.json"

storage_service = StorageService()
detection_service = DetectionService(model_path=MODEL_PATH, storage=storage_service)
stream_manager = EventStreamManager(storage=storage_service, max_history=200)


class ActivityRequest(BaseModel):
    timestamp: str
    user_id: str
    user_role: str
    resource_id: str
    resource_type: str
    action: str
    source_ip: str
    bytes_transferred: int
    objects_accessed: int
    sensitive_resource: bool
    success: bool
    source: Optional[str] = "api"
    event_id: Optional[str] = None


class FeedbackRequest(BaseModel):
    verdict: str  # "false_positive" | "confirm_threat" | "unfreeze"


class StepUpGrantRequest(BaseModel):
    source_ip: str
    ttl_minutes: int = 15


class CloudTrailSyncRequest(BaseModel):
    bucket_name: Optional[str] = None
    prefix: str = "AWSLogs/"
    max_files: int = 5


def execute_cloudtrail_sync(
    bucket_name: Optional[str] = None,
    prefix: str = "AWSLogs/",
    max_files: int = 5,
    create_replay_if_missing: bool = True,
) -> dict:
    resolved_bucket = bucket_name or os.getenv("CLOUDTRAIL_BUCKET_NAME", "")
    region = os.getenv("AWS_DEFAULT_REGION", "ap-south-1")
    aws_profile = os.getenv("AWS_PROFILE")
    access_key = os.getenv("AWS_ACCESS_KEY_ID")
    secret_key = os.getenv("AWS_SECRET_ACCESS_KEY")

    ingestion = CloudTrailIngestionService(
        bucket_name=resolved_bucket,
        region_name=region,
        aws_profile=aws_profile,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
    )

    mode = "aws-s3"
    note = None
    try:
        df = ingestion.fetch_recent_logs(prefix=prefix, max_files=max_files)
    except Exception as exc:
        mode = "local-cloudtrail-replay"
        note = f"AWS S3 unavailable ({type(exc).__name__}); synced from local CloudTrail .json.gz replay."
        df = ingestion.fetch_local_replay_logs(create_default_if_missing=create_replay_if_missing)

    if df.empty:
        return {"ingested": 0, "anomalies": 0, "mode": mode, "note": note, "events": []}

    ingested_results = []
    anomalies_found = 0
    for _, row in df.iterrows():
        activity = row.to_dict()
        ev_id = activity.get("event_id")
        if ev_id and storage_service.is_ingested(ev_id):
            continue
        if ev_id:
            storage_service.mark_ingested(ev_id, mode)

        result = detection_service.analyze(activity)
        stream_manager.publish(result)
        ingested_results.append(result)
        if result["isAnomaly"]:
            anomalies_found += 1

    return {
        "ingested": len(ingested_results),
        "anomalies": anomalies_found,
        "mode": mode,
        "note": note,
        "events": ingested_results[:20],
    }


@router.get("/health")
def health_check():
    return {
        "status": "ok",
        "awsProfile": os.getenv("AWS_PROFILE") or "env/default",
        "awsRegion": os.getenv("AWS_DEFAULT_REGION", "ap-south-1"),
        "cloudtrailConfigured": bool(os.getenv("CLOUDTRAIL_BUCKET_NAME")),
        "persistence": "sqlite-wal",
        "pollIntervalSeconds": int(os.getenv("CLOUDTRAIL_POLL_INTERVAL_SECONDS", "45")),
    }


@router.post("/api/v1/anomaly/analyze")
def analyze_activity(request: ActivityRequest):
    result = detection_service.analyze(request.model_dump())
    stream_manager.publish(result)
    return result


@router.get("/api/v1/events/recent")
def get_recent_events(limit: int = 30):
    return {
        "events": stream_manager.get_recent(limit=limit),
        "incidents": storage_service.list_incidents(limit=20),
        "stats": stream_manager.get_stats(detection_service.baseline_service.frozen_users),
    }


@router.get("/api/v1/stats")
def get_stats():
    return stream_manager.get_stats(detection_service.baseline_service.frozen_users)


@router.post("/api/v1/events/clear")
def clear_events():
    stream_manager.clear()
    detection_service.baseline_service.recent_activity.clear()
    detection_service.baseline_service.frozen_users.clear()
    return {"cleared": True, "stats": stream_manager.get_stats(set())}


@router.get("/api/v1/incidents")
def list_incidents(limit: int = 30):
    return {"incidents": storage_service.list_incidents(limit=limit)}


@router.get("/api/v1/incidents/{incident_id}")
def get_incident(incident_id: str):
    inc = storage_service.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return inc


@router.post("/api/v1/incidents/{incident_id}/resolve")
def resolve_incident(incident_id: str, unfreeze_user: bool = True):
    inc = storage_service.update_incident_status(incident_id, "RESOLVED")
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    if unfreeze_user:
        detection_service.baseline_service.unfreeze_user(inc["userId"])
    return {
        "incident": inc,
        "frozenUsers": sorted(list(detection_service.baseline_service.frozen_users)),
    }


@router.get("/api/v1/users/{user_id}/status")
def get_user_status(user_id: str):
    return {
        "userId": user_id,
        "frozen": detection_service.baseline_service.is_user_frozen(user_id),
        "frozenDetails": storage_service.get_frozen_details(user_id),
    }


@router.post("/api/v1/users/{user_id}/unfreeze")
def unfreeze_user(user_id: str):
    detection_service.baseline_service.unfreeze_user(user_id)
    return {"userId": user_id, "frozen": False}


@router.post("/api/v1/users/{user_id}/step-up-verify")
def verify_step_up(user_id: str, body: StepUpGrantRequest):
    if detection_service.baseline_service.is_user_frozen(user_id):
        raise HTTPException(status_code=403, detail="Frozen accounts require analyst unfreeze.")
    until = detection_service.baseline_service.grant_step_up(
        user_id=user_id,
        source_ip=body.source_ip,
        ttl_minutes=body.ttl_minutes,
    )
    return {"userId": user_id, "verifiedUntil": until}


@router.post("/api/v1/alerts/{event_id}/feedback")
def submit_alert_feedback(event_id: str, body: FeedbackRequest):
    if body.verdict not in {"false_positive", "confirm_threat", "unfreeze"}:
        raise HTTPException(status_code=400, detail="Invalid verdict")

    event = stream_manager.find_event(event_id)
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")

    entry = detection_service.baseline_service.record_feedback(event, body.verdict)
    event["analystVerdict"] = body.verdict
    event["frozen"] = detection_service.baseline_service.is_user_frozen(event["userId"])
    storage_service.save_event(event)
    stream_manager.reload_from_storage()

    return {
        "feedback": entry,
        "event": event,
        "incidents": storage_service.list_incidents(limit=20),
        "frozenUsers": sorted(list(detection_service.baseline_service.frozen_users)),
    }


@router.post("/api/v1/cloudtrail/sync")
def sync_cloudtrail_logs(body: Optional[CloudTrailSyncRequest] = None):
    req = body or CloudTrailSyncRequest()
    return execute_cloudtrail_sync(
        bucket_name=req.bucket_name,
        prefix=req.prefix,
        max_files=req.max_files,
        create_replay_if_missing=True,
    )


@router.get("/api/v1/evaluation")
def get_evaluation_report():
    if not EVAL_REPORT_PATH.exists():
        from evaluate import evaluate_model

        report = evaluate_model()
        if report:
            return report
        raise HTTPException(status_code=500, detail="Could not generate evaluation report.")
    return json.loads(EVAL_REPORT_PATH.read_text(encoding="utf-8"))


@router.get("/api/v1/events/stream")
async def stream_events(request: Request):
    queue = stream_manager.subscribe()

    async def event_generator():
        try:
            snapshot = {
                "type": "snapshot",
                "events": stream_manager.get_recent(limit=20),
                "incidents": storage_service.list_incidents(limit=20),
                "stats": stream_manager.get_stats(detection_service.baseline_service.frozen_users),
            }
            yield f"event: snapshot\ndata: {json.dumps(snapshot)}\n\n"

            while True:
                if await request.is_disconnected():
                    break
                try:
                    event_data = await asyncio.wait_for(queue.get(), timeout=15.0)
                    payload = {
                        "type": "activity",
                        "event": event_data,
                        "incidents": storage_service.list_incidents(limit=20),
                        "stats": stream_manager.get_stats(detection_service.baseline_service.frozen_users),
                    }
                    yield f"event: activity\ndata: {json.dumps(payload)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            stream_manager.unsubscribe(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
