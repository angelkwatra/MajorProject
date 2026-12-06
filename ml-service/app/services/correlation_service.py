from datetime import datetime, timedelta, timezone
from typing import Optional
import uuid
from app.services.containment_service import ContainmentService
from app.services.storage_service import StorageService


class IncidentCorrelationService:
    """Groups related anomalous or step-up events into multi-stage security incidents."""

    def __init__(self, storage: StorageService, containment: ContainmentService, window_minutes: int = 30):
        self.storage = storage
        self.containment = containment
        self.window_minutes = window_minutes

    @staticmethod
    def _parse_ts(ts: str) -> datetime:
        try:
            if ts and ts.endswith("Z"):
                ts = ts[:-1] + "+00:00"
            dt = datetime.fromisoformat(ts)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except Exception:
            return datetime.now(timezone.utc)

    @staticmethod
    def _infer_stage(signals: dict, policy_action: str) -> str:
        if signals.get("massObjectAccess") or signals.get("largeDataTransfer") or signals.get("rapidBurst"):
            return "Data Exfiltration"
        if signals.get("sensitiveResourceAccess"):
            return "Sensitive Data Access"
        if signals.get("newIp") or signals.get("unusualHour"):
            return "Suspicious Session / Credential Anomaly"
        if policy_action == "BLOCK":
            return "Policy Violation / Containment"
        return "Anomalous Activity"

    @staticmethod
    def _severity_from_score(max_score: int) -> str:
        if max_score >= 85:
            return "CRITICAL"
        if max_score >= 70:
            return "HIGH"
        return "MEDIUM"

    def correlate_event(self, event_result: dict) -> Optional[dict]:
        """Attaches an anomalous or STEP_UP_OTP event to an existing open incident or creates one."""
        policy = event_result.get("policyAction", "ALLOW")
        if not event_result.get("isAnomaly") and policy == "ALLOW":
            return None

        user_id = event_result["userId"]
        event_ts = event_result.get("timestamp") or datetime.now(timezone.utc).isoformat()
        event_dt = self._parse_ts(event_ts)

        existing = self.storage.get_open_incident_for_user(user_id)
        reuse_existing = False
        if existing:
            last_dt = self._parse_ts(existing["lastSeen"])
            if abs((event_dt - last_dt).total_seconds()) <= self.window_minutes * 60:
                reuse_existing = True

        signals = event_result.get("signals", {})
        stage = self._infer_stage(signals, policy)
        resource_id = event_result.get("resourceId", "unknown")

        if reuse_existing and existing:
            incident_id = existing["incidentId"]
            resources = list(dict.fromkeys([*existing["affectedResources"], resource_id]))
            max_score = max(existing["maxRiskScore"], int(event_result["anomalyScore"]))
            event_count = existing["eventCount"] + 1
            recs = list(
                dict.fromkeys([*existing["recommendedActions"], *event_result.get("recommendedActions", [])])
            )
            status = "CONTAINED" if (policy == "BLOCK" or existing["status"] == "CONTAINED") else "OPEN"
            first_seen = existing["firstSeen"]
            last_seen = event_ts
            # Keep highest severity stage
            stage_priority = {
                "Anomalous Activity": 1,
                "Suspicious Session / Credential Anomaly": 2,
                "Sensitive Data Access": 3,
                "Policy Violation / Containment": 4,
                "Data Exfiltration": 5,
            }
            attack_stage = (
                stage
                if stage_priority.get(stage, 0) >= stage_priority.get(existing["attackStage"], 0)
                else existing["attackStage"]
            )
            containment = existing.get("containment") or {}
        else:
            incident_id = f"INC-{datetime.now(timezone.utc).strftime('%H%M%S')}-{str(uuid.uuid4())[:4].upper()}"
            resources = [resource_id]
            max_score = int(event_result["anomalyScore"])
            event_count = 1
            recs = list(event_result.get("recommendedActions", []))
            status = "CONTAINED" if policy == "BLOCK" else "OPEN"
            first_seen = event_ts
            last_seen = event_ts
            attack_stage = stage
            containment = {}

        if status == "CONTAINED" and not containment:
            containment = self.containment.build_aws_containment_plan(
                user_id=user_id,
                source_ip=event_result.get("sourceIp", "unknown"),
                resource_id=resource_id,
                reason="; ".join(event_result.get("explanation", [])) or attack_stage,
            )

        incident = {
            "incidentId": incident_id,
            "userId": user_id,
            "severity": self._severity_from_score(max_score),
            "status": status,
            "attackStage": attack_stage,
            "maxRiskScore": max_score,
            "eventCount": event_count,
            "affectedResources": resources,
            "recommendedActions": recs,
            "containment": containment,
            "firstSeen": first_seen,
            "lastSeen": last_seen,
        }
        self.storage.save_incident(incident)
        event_result["incidentId"] = incident_id
        return self.storage.get_incident(incident_id)
