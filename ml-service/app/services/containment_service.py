import json
import os
from datetime import datetime, timezone
from typing import Dict, List


class ContainmentService:
    """Generates explainable remediation recommendations and sandbox AWS IAM containment policies."""

    def build_recommendations(self, activity: dict, signals: dict, policy_action: str) -> List[str]:
        recommendations: List[str] = []
        source_ip = activity.get("source_ip") or activity.get("sourceIp") or "unknown"
        resource = activity.get("resource_id") or activity.get("resourceId") or "unknown"
        data_class = activity.get("data_classification") or activity.get("dataClassification") or "INTERNAL"

        if policy_action == "BLOCK":
            recommendations.append("Freeze user trading & S3 vault session immediately and revoke active tokens.")
        elif policy_action == "STEP_UP_OTP":
            recommendations.append("Require 6-digit Step-Up OTP verification before releasing the requested resource.")

        if signals.get("newIp") or signals.get("new_ip"):
            recommendations.append(f"Verify or block unfamiliar source IP {source_ip} at WAF/API gateway.")
        if signals.get("unusualHour") or signals.get("unusual_hour"):
            recommendations.append("Confirm off-hours access with identity owner; enforce time-of-day conditional access.")
        if signals.get("massObjectAccess") or signals.get("mass_object_access") or signals.get("largeDataTransfer") or signals.get("large_data_transfer"):
            recommendations.append(f"Quarantine S3 read permissions on '{resource}' and inspect downstream egress.")
        if signals.get("rapidBurst") or signals.get("rapid_burst"):
            recommendations.append("Apply rate limiting / pre-signed URL throttling on sensitive vault prefixes.")
        if data_class == "PII_CRITICAL":
            recommendations.append("Escalate to DPDP/SEBI compliance audit for potential PAN/Aadhaar KYC exposure.")

        if not recommendations:
            recommendations.append("Continue passive monitoring; no containment required.")
        return recommendations

    def build_aws_containment_plan(self, user_id: str, source_ip: str, resource_id: str, reason: str) -> Dict:
        """
        Builds an AWS IAM inline Deny policy + S3 quarantine payload.
        Executes in dry-run sandbox mode unless ENABLE_AWS_CONTAINMENT=true with valid AWS IAM permissions.
        """
        cutoff_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        deny_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "CloudSentinelQuarantineS3Vault",
                    "Effect": "Deny",
                    "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject"],
                    "Resource": [
                        "arn:aws:s3:::angelone-vault-*",
                        "arn:aws:s3:::angelone-vault-*/*",
                    ],
                },
                {
                    "Sid": "CloudSentinelRevokeOlderTokensAndIp",
                    "Effect": "Deny",
                    "Action": "*",
                    "Resource": "*",
                    "Condition": {
                        "DateLessThan": {"aws:TokenIssueTime": cutoff_iso},
                    },
                },
            ],
        }

        mode = "aws-sandbox-dry-run"
        execution_note = (
            f"Dry-run containment generated for '{user_id}' (IP {source_ip}, resource {resource_id}). "
            "No live AWS IAM mutation executed."
        )

        if os.getenv("ENABLE_AWS_CONTAINMENT", "").lower() == "true":
            try:
                import boto3

                iam = boto3.client("iam", region_name=os.getenv("AWS_DEFAULT_REGION", "ap-south-1"))
                iam.put_user_policy(
                    UserName=f"sandbox-{user_id}",
                    PolicyName="CloudSentinelAutoQuarantine",
                    PolicyDocument=json.dumps(deny_policy),
                )
                mode = "aws-iam-enforced"
                execution_note = f"Applied inline Deny policy CloudSentinelAutoQuarantine to sandbox-{user_id}."
            except Exception as exc:
                mode = "aws-sandbox-fallback"
                execution_note = f"AWS IAM containment fallback ({type(exc).__name__}); local SOAR freeze active."

        return {
            "mode": mode,
            "targetIdentity": user_id,
            "sourceIp": source_ip,
            "resource": resource_id,
            "reason": reason,
            "executedAt": cutoff_iso,
            "note": execution_note,
            "iamDenyPolicy": deny_policy,
        }
