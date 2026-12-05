from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Set


class BaselineService:
    def __init__(self):
        # Pre-populated baselines for core tests and AngelOne brokerage demo personas.
        self.baselines: Dict[str, dict] = {
            "user-001": {
                "average_bytes_transferred": 2048,
                "average_objects_accessed": 1,
                "normal_hours": (9, 18),
                "known_ips": {"10.0.0.10", "10.0.0.11"},
                "average_requests_per_hour": 15,
                "common_resources": {"bucket-dev", "bucket-logs"},
            },
            "trader-aarav": {
                "average_bytes_transferred": 180000,
                "average_objects_accessed": 2,
                "normal_hours": (9, 18),
                "known_ips": {"103.21.58.12", "127.0.0.1"},
                "average_requests_per_hour": 20,
                "common_resources": {"angelone-vault/contract-notes", "angelone-vault/portfolio"},
            },
            "trader-priya": {
                "average_bytes_transferred": 250000,
                "average_objects_accessed": 3,
                "normal_hours": (8, 20),
                "known_ips": {"49.36.112.44", "127.0.0.1"},
                "average_requests_per_hour": 30,
                "common_resources": {"angelone-vault/contract-notes", "angelone-vault/market-reports"},
            },
            "ops-vikram": {
                "average_bytes_transferred": 500000,
                "average_objects_accessed": 5,
                "normal_hours": (9, 19),
                "known_ips": {"10.10.2.15", "127.0.0.1"},
                "average_requests_per_hour": 40,
                "common_resources": {"angelone-vault/compliance-summary", "angelone-vault/contract-notes"},
            },
        }
        self.recent_activity: Dict[str, deque] = defaultdict(lambda: deque(maxlen=100))
        self.frozen_users: Set[str] = set()
        self.feedback_log: List[dict] = []

    def get_user_baseline(self, user_id: str) -> dict:
        return self.baselines.get(
            user_id,
            {
                "average_bytes_transferred": 1000,
                "average_objects_accessed": 5,
                "normal_hours": (9, 18),
                "known_ips": set(),
                "average_requests_per_hour": 10,
                "common_resources": set(),
            },
        )

    def _parse_ts(self, timestamp_str: str) -> datetime:
        try:
            if timestamp_str and timestamp_str.endswith("Z"):
                timestamp_str = timestamp_str[:-1] + "+00:00"
            dt = datetime.fromisoformat(timestamp_str)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except Exception:
            return datetime.now(timezone.utc)

    def record_and_get_window_stats(self, activity: dict, window_minutes: int = 5) -> dict:
        """Tracks rolling per-user activity to catch low-and-slow or rapid burst exfiltration."""
        user_id = activity["user_id"]
        ts = self._parse_ts(activity.get("timestamp", ""))
        cutoff = ts - timedelta(minutes=window_minutes)

        history = self.recent_activity[user_id]
        history.append(
            {
                "ts": ts,
                "bytes": int(activity.get("bytes_transferred", 0) or 0),
                "objects": int(activity.get("objects_accessed", 1) or 1),
                "sensitive": bool(activity.get("sensitive_resource", False)),
                "resource_id": activity.get("resource_id", ""),
            }
        )

        in_window = [item for item in history if cutoff <= item["ts"] <= ts + timedelta(seconds=5)]
        return {
            "windowMinutes": window_minutes,
            "eventsInWindow": len(in_window),
            "bytesInWindow": sum(item["bytes"] for item in in_window),
            "objectsInWindow": sum(item["objects"] for item in in_window),
            "sensitiveReadsInWindow": sum(1 for item in in_window if item["sensitive"]),
        }

    def freeze_user(self, user_id: str) -> None:
        self.frozen_users.add(user_id)

    def unfreeze_user(self, user_id: str) -> None:
        self.frozen_users.discard(user_id)

    def is_user_frozen(self, user_id: str) -> bool:
        return user_id in self.frozen_users

    def record_feedback(self, event: dict, verdict: str) -> dict:
        """Allows SOC analysts to mark false positives (adapting baseline) or confirm threats."""
        user_id = event.get("userId")
        source_ip = event.get("sourceIp")

        if verdict == "false_positive" and user_id:
            self.unfreeze_user(user_id)
            if user_id in self.baselines and source_ip:
                self.baselines[user_id].setdefault("known_ips", set()).add(source_ip)
        elif verdict == "confirm_threat" and user_id:
            self.freeze_user(user_id)
        elif verdict == "unfreeze" and user_id:
            self.unfreeze_user(user_id)

        entry = {
            "eventId": event.get("eventId"),
            "userId": user_id,
            "verdict": verdict,
            "recordedAt": datetime.now(timezone.utc).isoformat(),
        }
        self.feedback_log.append(entry)
        return entry
