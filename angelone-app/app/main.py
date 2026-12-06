import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import boto3
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")
LOCAL_VAULT_DIR = BASE_DIR / "local_vault"
LOCAL_VAULT_DIR.mkdir(parents=True, exist_ok=True)

SENTINEL_URL = os.getenv("SENTINEL_URL", "http://127.0.0.1:8000").rstrip("/")
VAULT_BUCKET = os.getenv("ANGELONE_VAULT_BUCKET", "").strip()
AWS_REGION = os.getenv("AWS_DEFAULT_REGION", "ap-south-1")

PERSONAS = {
    "trader-aarav": {
        "name": "Aarav Mehta",
        "role": "retail_trader",
        "default_ip": "103.21.58.12",
        "pan": "ABCDE1234F",
        "cash_balance": 245000.0,
        "holdings": [
            {"symbol": "RELIANCE", "qty": 25, "avg": 2840.0, "ltp": 2915.5},
            {"symbol": "TCS", "qty": 12, "avg": 3890.0, "ltp": 3962.0},
            {"symbol": "HDFCBANK", "qty": 40, "avg": 1610.0, "ltp": 1668.25},
        ],
    },
    "trader-priya": {
        "name": "Priya Sharma",
        "role": "hni_trader",
        "default_ip": "49.36.112.44",
        "pan": "PQRSX9876K",
        "cash_balance": 1480000.0,
        "holdings": [
            {"symbol": "INFY", "qty": 120, "avg": 1720.0, "ltp": 1814.0},
            {"symbol": "ICICIBANK", "qty": 150, "avg": 1180.0, "ltp": 1245.5},
        ],
    },
    "ops-vikram": {
        "name": "Vikram Nair",
        "role": "backoffice_admin",
        "default_ip": "10.10.2.15",
        "pan": "LMNOP4455Q",
        "cash_balance": 0.0,
        "holdings": [],
    },
}

WATCHLIST = [
    {"symbol": "NIFTY 50", "ltp": 24385.40, "change": "+0.64%"},
    {"symbol": "BANKNIFTY", "ltp": 52140.15, "change": "+0.81%"},
    {"symbol": "RELIANCE", "ltp": 2915.50, "change": "+1.12%"},
    {"symbol": "TCS", "ltp": 3962.00, "change": "-0.34%"},
    {"symbol": "HDFCBANK", "ltp": 1668.25, "change": "+0.95%"},
    {"symbol": "INFY", "ltp": 1814.00, "change": "+1.48%"},
]

SAMPLE_DOCUMENTS = {
    "contract-notes/2026-12-contract-note.json": {
        "sensitive": False,
        "label": "Daily Contract Note (PDF/JSON)",
        "payload": {"docType": "ContractNote", "exchange": "NSE", "trades": 3, "netValue": 142500},
    },
    "kyc-docs/pan-aadhaar-bundle.json": {
        "sensitive": True,
        "label": "Customer KYC & PAN Vault",
        "payload": {"docType": "KYC_PII", "records": 500, "classification": "SEBI_DPDP_CRITICAL"},
    },
    "market-reports/nifty-outlook.json": {
        "sensitive": False,
        "label": "NSE Market Research Report",
        "payload": {"docType": "Research", "index": "NIFTY50", "sentiment": "Bullish"},
    },
}


def _build_s3_client():
    if not VAULT_BUCKET:
        return None
    session_kwargs = {"region_name": AWS_REGION}
    ak = os.getenv("ANGELONE_AWS_ACCESS_KEY_ID") or os.getenv("AWS_ACCESS_KEY_ID")
    sk = os.getenv("ANGELONE_AWS_SECRET_ACCESS_KEY") or os.getenv("AWS_SECRET_ACCESS_KEY")
    profile = os.getenv("AWS_PROFILE")
    if ak and sk:
        session_kwargs["aws_access_key_id"] = ak
        session_kwargs["aws_secret_access_key"] = sk
    elif profile:
        session_kwargs["profile_name"] = profile
    try:
        return boto3.Session(**session_kwargs).client("s3")
    except Exception as exc:
        print(f"Warning: AWS S3 client init failed ({exc}); falling back to local vault.")
        return None


s3_client = _build_s3_client()
aws_s3_active = bool(s3_client and VAULT_BUCKET)


def _local_put(key: str, raw: bytes) -> dict:
    dest = LOCAL_VAULT_DIR / key
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(raw)
    return {"storage": "local-vault", "bucket": "local_vault/", "key": key, "bytes": len(raw)}


def _vault_put(key: str, data: dict) -> dict:
    global aws_s3_active
    raw = json.dumps(data, indent=2).encode("utf-8")
    if s3_client and VAULT_BUCKET and aws_s3_active:
        try:
            s3_client.put_object(Bucket=VAULT_BUCKET, Key=key, Body=raw, ContentType="application/json")
            return {"storage": "aws-s3", "bucket": VAULT_BUCKET, "key": key, "bytes": len(raw)}
        except Exception as exc:
            print(f"Warning: AWS S3 put_object failed ({exc}); switching to local vault.")
            aws_s3_active = False
    return _local_put(key, raw)


def _vault_get(key: str) -> dict:
    global aws_s3_active
    if s3_client and VAULT_BUCKET and aws_s3_active:
        try:
            obj = s3_client.get_object(Bucket=VAULT_BUCKET, Key=key)
            body = obj["Body"].read()
            return {"storage": "aws-s3", "bucket": VAULT_BUCKET, "key": key, "bytes": len(body)}
        except Exception:
            try:
                doc = SAMPLE_DOCUMENTS.get(key, {"payload": {"key": key}})
                raw = json.dumps(doc["payload"], indent=2).encode("utf-8")
                s3_client.put_object(Bucket=VAULT_BUCKET, Key=key, Body=raw, ContentType="application/json")
                obj = s3_client.get_object(Bucket=VAULT_BUCKET, Key=key)
                body = obj["Body"].read()
                return {"storage": "aws-s3", "bucket": VAULT_BUCKET, "key": key, "bytes": len(body)}
            except Exception as exc:
                print(f"Warning: AWS S3 get_object failed ({exc}); switching to local vault.")
                aws_s3_active = False

    dest = LOCAL_VAULT_DIR / key
    if not dest.exists():
        doc = SAMPLE_DOCUMENTS.get(key, {"payload": {"key": key}})
        _local_put(key, json.dumps(doc["payload"], indent=2).encode("utf-8"))
    body = dest.read_bytes()
    return {"storage": "local-vault", "bucket": "local_vault/", "key": key, "bytes": len(body)}


def _send_to_sentinel(event: dict) -> dict:
    req = urllib.request.Request(
        f"{SENTINEL_URL}/api/v1/anomaly/analyze",
        data=json.dumps(event).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        return {
            "userId": event["user_id"],
            "anomalyScore": 0,
            "isAnomaly": False,
            "policyAction": "ALLOW",
            "frozen": False,
            "explanation": [f"CloudSentinel offline ({exc.reason})"],
            "sentinelOffline": True,
        }


def _check_sentinel_user_status(user_id: str) -> bool:
    try:
        with urllib.request.urlopen(f"{SENTINEL_URL}/api/v1/users/{user_id}/status", timeout=2) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return bool(data.get("frozen", False))
    except Exception:
        return False


def _now_market_hour_iso() -> str:
    # Use today's date at 11:30 IST (+05:30) for predictable normal market-hours demo events
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return f"{today}T11:30:00"


app = FastAPI(title="AngelOne Pulse - Brokerage & KYC Vault Demo")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class OrderRequest(BaseModel):
    user_id: str
    symbol: str
    side: str
    qty: int
    price: float


class VaultAccessRequest(BaseModel):
    user_id: str
    doc_key: str
    action: str = "GetObject"
    source_ip: Optional[str] = None
    objects_accessed: int = 1
    bytes_override: Optional[int] = None
    unusual_hour: bool = False


class ScenarioRequest(BaseModel):
    user_id: str
    scenario: str


@app.get("/", response_class=HTMLResponse)
def serve_ui():
    html_path = BASE_DIR / "static" / "index.html"
    return html_path.read_text(encoding="utf-8")


@app.get("/api/status")
def app_status():
    sentinel_ok = False
    try:
        with urllib.request.urlopen(f"{SENTINEL_URL}/health", timeout=2) as resp:
            sentinel_ok = resp.status == 200
    except Exception:
        sentinel_ok = False

    return {
        "app": "AngelOne Pulse Demo",
        "vaultMode": "aws-s3" if aws_s3_active else "local-vault",
        "vaultBucket": VAULT_BUCKET if aws_s3_active else "local_vault/",
        "awsRegion": AWS_REGION,
        "sentinelUrl": SENTINEL_URL,
        "sentinelConnected": sentinel_ok,
    }


@app.get("/api/portfolio/{user_id}")
def get_portfolio(user_id: str):
    persona = PERSONAS.get(user_id)
    if not persona:
        raise HTTPException(status_code=404, detail="Unknown trader persona")
    return {
        "userId": user_id,
        "profile": persona,
        "watchlist": WATCHLIST,
        "frozen": _check_sentinel_user_status(user_id),
        "documents": [
            {"key": k, "label": v["label"], "sensitive": v["sensitive"]}
            for k, v in SAMPLE_DOCUMENTS.items()
        ],
    }


@app.post("/api/orders")
def place_order(order: OrderRequest):
    persona = PERSONAS.get(order.user_id)
    if not persona:
        raise HTTPException(status_code=404, detail="Unknown trader persona")

    event = {
        "timestamp": _now_market_hour_iso(),
        "user_id": order.user_id,
        "user_role": persona["role"],
        "resource_id": f"angelone-vault/orders/{order.symbol}",
        "resource_type": "BrokerageAPI",
        "action": f"PlaceOrder_{order.side.upper()}",
        "source_ip": persona["default_ip"],
        "bytes_transferred": 2400,
        "objects_accessed": 1,
        "sensitive_resource": False,
        "success": True,
        "source": "angelone-realtime",
    }
    verdict = _send_to_sentinel(event)
    if verdict.get("policyAction") == "BLOCK":
        raise HTTPException(
            status_code=403,
            detail={
                "message": "Order blocked in real time by CloudSentinel AI.",
                "sentinel": verdict,
            },
        )
    return {
        "status": "EXECUTED",
        "order": order.model_dump(),
        "sentinel": verdict,
    }


@app.post("/api/vault/seed")
def seed_vault():
    results = [_vault_put(key, doc["payload"]) for key, doc in SAMPLE_DOCUMENTS.items()]
    return {"seeded": len(results), "files": results}


@app.post("/api/vault/access")
def access_vault(req: VaultAccessRequest):
    persona = PERSONAS.get(req.user_id)
    if not persona:
        raise HTTPException(status_code=404, detail="Unknown trader persona")

    doc_meta = SAMPLE_DOCUMENTS.get(req.doc_key, {"sensitive": "kyc" in req.doc_key.lower()})
    vault_res = _vault_get(req.doc_key)

    ts = (
        f"{datetime.now(timezone.utc).strftime('%Y-%m-%d')}T02:30:00"
        if req.unusual_hour
        else _now_market_hour_iso()
    )
    resource_prefix = VAULT_BUCKET or "angelone-vault"
    event = {
        "timestamp": ts,
        "user_id": req.user_id,
        "user_role": persona["role"],
        "resource_id": f"{resource_prefix}/{req.doc_key}",
        "resource_type": "S3",
        "action": req.action,
        "source_ip": req.source_ip or persona["default_ip"],
        "bytes_transferred": req.bytes_override if req.bytes_override is not None else vault_res["bytes"],
        "objects_accessed": req.objects_accessed,
        "sensitive_resource": bool(doc_meta["sensitive"]),
        "success": True,
        "source": "angelone-realtime",
    }

    verdict = _send_to_sentinel(event)
    blocked = verdict.get("policyAction") == "BLOCK"
    return {
        "allowed": not blocked,
        "vault": None if blocked else vault_res,
        "sentinel": verdict,
    }


@app.post("/api/simulate/scenario")
def run_scenario(req: ScenarioRequest):
    persona = PERSONAS.get(req.user_id)
    if not persona:
        raise HTTPException(status_code=404, detail="Unknown trader persona")

    if req.scenario == "normal_trade":
        return place_order(OrderRequest(user_id=req.user_id, symbol="RELIANCE", side="BUY", qty=5, price=2915.5))

    if req.scenario == "contract_note_download":
        return access_vault(
            VaultAccessRequest(
                user_id=req.user_id,
                doc_key="contract-notes/2026-12-contract-note.json",
                objects_accessed=1,
            )
        )

    if req.scenario == "account_takeover":
        return access_vault(
            VaultAccessRequest(
                user_id=req.user_id,
                doc_key="kyc-docs/pan-aadhaar-bundle.json",
                source_ip="185.220.101.45",
                objects_accessed=40,
                bytes_override=120000000,
                unusual_hour=True,
            )
        )

    if req.scenario == "insider_kyc_exfil":
        return access_vault(
            VaultAccessRequest(
                user_id=req.user_id,
                doc_key="kyc-docs/pan-aadhaar-bundle.json",
                source_ip="203.0.113.99",
                objects_accessed=1850,
                bytes_override=6400000000,
                unusual_hour=True,
            )
        )

    if req.scenario == "low_and_slow_drip":
        verdicts = []
        for _ in range(5):
            res = access_vault(
                VaultAccessRequest(
                    user_id=req.user_id,
                    doc_key="kyc-docs/pan-aadhaar-bundle.json",
                    objects_accessed=2,
                    bytes_override=450000,
                    unusual_hour=False,
                )
            )
            verdicts.append(res)
            time.sleep(0.15)
        return {"allowed": verdicts[-1]["allowed"], "burstCount": len(verdicts), "sentinel": verdicts[-1]["sentinel"]}

    raise HTTPException(status_code=400, detail="Unknown scenario")
