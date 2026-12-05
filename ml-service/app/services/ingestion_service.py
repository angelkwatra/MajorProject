import boto3
import json
import gzip
from io import BytesIO
from typing import Optional
import pandas as pd

SENSITIVE_KEYWORDS = ("kyc", "pan", "aadhaar", "customer-data", "contract-note", "ledger")


class CloudTrailIngestionService:
    def __init__(
        self,
        bucket_name: str,
        region_name: str = "ap-south-1",
        aws_profile: Optional[str] = None,
        aws_access_key_id: Optional[str] = None,
        aws_secret_access_key: Optional[str] = None,
    ):
        session_kwargs = {"region_name": region_name}
        if aws_access_key_id and aws_secret_access_key:
            session_kwargs["aws_access_key_id"] = aws_access_key_id
            session_kwargs["aws_secret_access_key"] = aws_secret_access_key
        elif aws_profile:
            session_kwargs["profile_name"] = aws_profile

        session = boto3.Session(**session_kwargs)
        self.s3_client = session.client("s3")
        self.bucket_name = bucket_name

    def fetch_recent_logs(self, prefix: str = "AWSLogs/", max_files: int = 10) -> pd.DataFrame:
        """
        Fetches and parses CloudTrail .json.gz logs from S3.
        If prefix is 'AWSLogs/', automatically inspects the most recent log objects in the bucket.
        """
        paginator = self.s3_client.get_paginator("list_objects_v2")
        gz_objects = []
        for page in paginator.paginate(Bucket=self.bucket_name, Prefix=prefix):
            for obj in page.get("Contents", []):
                if obj["Key"].endswith(".json.gz"):
                    gz_objects.append(obj)

        if not gz_objects:
            return pd.DataFrame()

        # Sort newest first so we inspect the latest real AWS CloudTrail activity
        gz_objects.sort(key=lambda o: o["LastModified"], reverse=True)
        all_events = []

        for obj in gz_objects[:max_files]:
            key = obj["Key"]
            s3_object = self.s3_client.get_object(Bucket=self.bucket_name, Key=key)
            gzipped_content = s3_object["Body"].read()

            with gzip.GzipFile(fileobj=BytesIO(gzipped_content)) as gz:
                log_data = json.loads(gz.read().decode("utf-8"))

            for record in log_data.get("Records", []):
                try:
                    resource_id = self._extract_resource_id(record)
                    is_sensitive = any(kw in resource_id.lower() for kw in SENSITIVE_KEYWORDS)
                    event = {
                        "event_id": record.get("eventID"),
                        "timestamp": record.get("eventTime"),
                        "user_id": record.get("userIdentity", {}).get("userName")
                        or record.get("userIdentity", {}).get("arn", "unknown"),
                        "user_role": record.get("userIdentity", {}).get("type", "unknown"),
                        "resource_id": resource_id,
                        "resource_type": record.get("eventSource", "unknown"),
                        "action": record.get("eventName", "unknown"),
                        "source_ip": record.get("sourceIPAddress", "unknown"),
                        "bytes_transferred": self._extract_bytes(record),
                        "objects_accessed": 1,
                        "sensitive_resource": is_sensitive,
                        "success": "errorCode" not in record,
                        "source": "aws-cloudtrail",
                    }
                    all_events.append(event)
                except Exception as e:
                    print(f"Error parsing record: {e}")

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
