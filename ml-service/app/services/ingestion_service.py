import boto3
import gzip
import json
import os
from io import BytesIO
from pathlib import Path
from typing import List, Optional
import pandas as pd

SENSITIVE_KEYWORDS = ("kyc", "pan", "aadhaar", "customer-data", "contract-note", "ledger")


def _default_replay_records() -> dict:
    return {
        "Records": [
            {
                "eventVersion": "1.09",
                "eventID": "ct-replay-001",
                "eventTime": "2026-12-06T11:25:00Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "PutObject",
                "sourceIPAddress": "103.21.58.12",
                "userIdentity": {
                    "type": "IAMUser",
                    "userName": "trader-aarav",
                    "arn": "arn:aws:iam::620681824374:user/angelone-demo-app",
                },
                "requestParameters": {
                    "bucketName": "angelone-vault-926e98586c80fedb2d0282c140",
                    "key": "contract-notes/2026-12-contract-note.json",
                },
                "additionalEventData": {"bytesTransferredIn": 148000},
            },
            {
                "eventVersion": "1.09",
                "eventID": "ct-replay-002",
                "eventTime": "2026-12-06T02:45:00Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "GetObject",
                "sourceIPAddress": "185.220.101.45",
                "userIdentity": {
                    "type": "IAMUser",
                    "userName": "ops-vikram",
                    "arn": "arn:aws:iam::620681824374:user/ops-vikram",
                },
                "requestParameters": {
                    "bucketName": "angelone-vault-926e98586c80fedb2d0282c140",
                    "key": "kyc-docs/pan-aadhaar-bundle.json",
                },
                "additionalEventData": {"bytesTransferredOut": 5368709120},
            },
        ]
    }


class CloudTrailIngestionService:
    def __init__(
        self,
        bucket_name: str = "",
        region_name: str = "ap-south-1",
        aws_profile: Optional[str] = None,
        aws_access_key_id: Optional[str] = None,
        aws_secret_access_key: Optional[str] = None,
    ):
        self.bucket_name = bucket_name
        self.s3_client = None
        if bucket_name:
            session_kwargs = {"region_name": region_name}
            if aws_access_key_id and aws_secret_access_key:
                session_kwargs["aws_access_key_id"] = aws_access_key_id
                session_kwargs["aws_secret_access_key"] = aws_secret_access_key
            elif aws_profile:
                session_kwargs["profile_name"] = aws_profile
            try:
                self.s3_client = boto3.Session(**session_kwargs).client("s3")
            except Exception:
                self.s3_client = None

    def _parse_gzip_bytes(self, gzipped_content: bytes, source: str = "aws-cloudtrail") -> List[dict]:
        with gzip.GzipFile(fileobj=BytesIO(gzipped_content)) as gz:
            log_data = json.loads(gz.read().decode("utf-8"))

        parsed: List[dict] = []
        for record in log_data.get("Records", []):
            try:
                resource_id = self._extract_resource_id(record)
                is_sensitive = any(kw in resource_id.lower() for kw in SENSITIVE_KEYWORDS)
                bytes_val = self._extract_bytes(record)
                parsed.append(
                    {
                        "event_id": record.get("eventID"),
                        "timestamp": record.get("eventTime"),
                        "user_id": record.get("userIdentity", {}).get("userName")
                        or record.get("userIdentity", {}).get("arn", "unknown"),
                        "user_role": record.get("userIdentity", {}).get("type", "unknown"),
                        "resource_id": resource_id,
                        "resource_type": record.get("eventSource", "unknown"),
                        "action": record.get("eventName", "unknown"),
                        "source_ip": record.get("sourceIPAddress", "unknown"),
                        "bytes_transferred": bytes_val,
                        "objects_accessed": 500 if bytes_val >= 1000000000 else 1,
                        "sensitive_resource": is_sensitive,
                        "success": "errorCode" not in record,
                        "source": source,
                    }
                )
            except Exception as e:
                print(f"Error parsing record: {e}")
        return parsed

    def fetch_recent_logs(self, prefix: str = "AWSLogs/", max_files: int = 10) -> pd.DataFrame:
        """Fetches and parses CloudTrail .json.gz logs from S3."""
        if not self.s3_client or not self.bucket_name:
            raise RuntimeError("S3 client or bucket is not configured.")

        paginator = self.s3_client.get_paginator("list_objects_v2")
        gz_objects = []
        for page in paginator.paginate(Bucket=self.bucket_name, Prefix=prefix):
            for obj in page.get("Contents", []):
                if obj["Key"].endswith(".json.gz"):
                    gz_objects.append(obj)

        if not gz_objects:
            return pd.DataFrame()

        gz_objects.sort(key=lambda o: o["LastModified"], reverse=True)
        all_events: List[dict] = []
        for obj in gz_objects[:max_files]:
            s3_object = self.s3_client.get_object(Bucket=self.bucket_name, Key=obj["Key"])
            all_events.extend(self._parse_gzip_bytes(s3_object["Body"].read(), source="aws-cloudtrail"))

        return pd.DataFrame(all_events)

    def fetch_local_replay_logs(
        self, replay_dir: Optional[str] = None, create_default_if_missing: bool = True
    ) -> pd.DataFrame:
        """Parses local CloudTrail .json.gz replay fixtures when no active AWS account is connected."""
        target_dir = Path(replay_dir) if replay_dir else Path(__file__).resolve().parents[2] / "data" / "cloudtrail_replay"
        target_dir.mkdir(parents=True, exist_ok=True)
        gz_files = sorted(target_dir.glob("*.json.gz"))
        if not gz_files and create_default_if_missing:
            sample_path = target_dir / "sample_cloudtrail.json.gz"
            with gzip.open(sample_path, "wt", encoding="utf-8") as f:
                json.dump(_default_replay_records(), f)
            gz_files = [sample_path]

        if not gz_files:
            return pd.DataFrame()

        all_events: List[dict] = []
        for path in gz_files:
            all_events.extend(self._parse_gzip_bytes(path.read_bytes(), source="cloudtrail-replay"))
        return pd.DataFrame(all_events)

    def _extract_resource_id(self, record: dict) -> str:
        req_params = record.get("requestParameters") or {}
        if req_params.get("bucketName") and req_params.get("key"):
            return f"{req_params['bucketName']}/{req_params['key']}"
        resources = record.get("resources", [])
        if resources:
            return resources[0].get("ARN", "unknown")
        return req_params.get("bucketName", "unknown")

    def _extract_bytes(self, record: dict) -> int:
        additional = record.get("additionalEventData") or {}
        bytes_out = additional.get("bytesTransferredOut", 0) or 0
        bytes_in = additional.get("bytesTransferredIn", 0) or 0
        return int(max(bytes_out, bytes_in))
