import boto3
import json
import gzip
from io import BytesIO
import pandas as pd

class CloudTrailIngestionService:
    def __init__(self, bucket_name: str, region_name: str = 'us-east-1'):
        self.s3_client = boto3.client('s3', region_name=region_name)
        self.bucket_name = bucket_name

    def fetch_recent_logs(self, prefix: str) -> pd.DataFrame:
        """
        Fetches and parses CloudTrail logs from S3.
        Prefix example: AWSLogs/123456789012/CloudTrail/us-east-1/2026/01/10/
        """
        response = self.s3_client.list_objects_v2(Bucket=self.bucket_name, Prefix=prefix)
        if 'Contents' not in response:
            return pd.DataFrame()

        all_events = []
        for obj in response['Contents']:
            key = obj['Key']
            if not key.endswith('.json.gz'):
                continue
                
            s3_object = self.s3_client.get_object(Bucket=self.bucket_name, Key=key)
            gzipped_content = s3_object['Body'].read()
            
            with gzip.GzipFile(fileobj=BytesIO(gzipped_content)) as gz:
                log_data = json.loads(gz.read().decode('utf-8'))
                
            for record in log_data.get('Records', []):
                # Standardize to our internal schema
                try:
                    event = {
                        "timestamp": record.get("eventTime"),
                        "user_id": record.get("userIdentity", {}).get("arn", "unknown"),
                        "user_role": record.get("userIdentity", {}).get("type", "unknown"),
                        "resource_id": self._extract_resource_id(record),
                        "resource_type": record.get("eventSource", "unknown"),
                        "action": record.get("eventName", "unknown"),
                        "source_ip": record.get("sourceIPAddress", "unknown"),
                        "bytes_transferred": self._extract_bytes(record),
                        "objects_accessed": 1,
                        "sensitive_resource": False, # Would be determined by a mapping rule in production
                        "success": "errorCode" not in record
                    }
                    all_events.append(event)
                except Exception as e:
                    print(f"Error parsing record: {e}")
                    
        return pd.DataFrame(all_events)

    def _extract_resource_id(self, record: dict) -> str:
        resources = record.get("resources", [])
        if resources and len(resources) > 0:
            return resources[0].get("ARN", "unknown")
        return "unknown"

    def _extract_bytes(self, record: dict) -> int:
        req_params = record.get("requestParameters")
        if req_params:
            # Usually bytes transferred are not in CloudTrail directly unless via S3 Data Events 'bytesTransferredOut'
            # For simplicity, returning a mock value if missing
            return int(record.get("additionalEventData", {}).get("bytesTransferredOut", 0))
        return 0
