from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Set
from app.services.storage_service import StorageService


DEFAULT_BASELINES: Dict[str, dict] = {
    "user-001": {
        "average_bytes_transferred": 2048.0,
        "average_objects_accessed": 1.0,
        "normal_hours": (9, 18),
        "known_ips": {"10.0.0.10", "10.0.0.11"},
        "average_requests_per_hour": 15,
        "common_resources": {"bucket-dev", "bucket-logs"},
        "normal_event_count": 100,
    },
    "trader-aarav": {
        "average_bytes_transferred": 180000.0,
        "average_objects_accessed": 2.0,
        "normal_hours": (9, 18),
        "known_ips": {"103.21.58.12", "127.0.0.1"},
        "average_requests_per_hour": 20,
        "common_resources": {"angelone-vault/contract-notes", "angelone-vault/portfolio"},
        "normal_event_count": 50,
    },
    "trader-priya": {
        "average_bytes_transferred": 250000.0,
        "average_objects_accessed": 3.0,
        "normal_hours": (8, 20),
        "known_ips": {"49.36.112.44", "127.0.0.1"},
        "average_requests_per_hour": 30,
        "common_resources": {"angelone-vault/contract-notes", "angelone-vault/market-reports"},
        "normal_event_count": 50,
    },
    "ops-vikram": {
        "average_bytes_transferred": 500000.0,
        "average_objects_accessed": 5.0,
        "normal_hours": (9, 19),
        "known_ips": {"10.10.2.15", "127.0.0.1"},
        "average_requests_per_hour": 40,
        "common_resources": {"angelone-vault/compliance-summary", "angelone-vault/contract-notes"},
        "normal_event_count": 50,
    },
}


class BaselineService:
    def __init__(self, storage: Optional[StorageService] = None):
        self.storage = storage or StorageService()
        self.baselines: Dict[str, dict] = {}
        self._load_or_seed_baselines()

        self.recent_activity: Dict[str, deque] = defaultdict(lambda: deque(maxlen=100))
        self.frozen_users: Set[str] = self.storage.load_frozen_users()
        self.feedback_log: List[dict] = []

    def _load_or_seed_baselines(self) -> None:
        persisted = self.storage.load_all_baselines()
        for uid, default_b in DEFAULT_BASELINES.items():
            if uid not in persisted:
                self.storage.upsert_baseline(uid, default_b)
                persisted[uid] = {
                    **default_b,
                    "known_ips": set(default_b["known_ips"]),
                    "common_resources": set(default_b["common_resources"]),
                }
        self.baselines = persisted

    def get_user_baseline(self, user_id: str) -> dict:
        return self.baselines.get(
            user_id,
            {
                "average_bytes_transferred": 1000.0,
                "average_objects_accessed": 5.0,
                "normal_hours": (9, 18),
                "known_ips": set(),
                "average_requests_per_hour": 10,
                "common_resources": set(),
                "normal_event_count": 1,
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

    def update_baseline_on_normal(self, activity: dict) -> None:
        """Poison-resistant EMA baseline update executed ONLY on ALLOW or false_positive events."""
        user_id = activity.get("user_id") or activity.get("userId")
        if not user_id:
            return

        baseline = self.get_user_baseline(user_id)
        alpha = 0.1
        obs_bytes = float(activity.get("bytes_transferred", activity.get("bytesTransferred", 0)) or 0)
        obs_objs = float(activity.get("objects_accessed", activity.get("objectsAccessed", 1)) or 1)

        # Keep EMA updates bounded so occasional large legitimate files don't distort drastically
        current_avg_b = float(baseline.get("average_bytes_transferred", 1000.0))
        current_avg_o = float(baseline.get("average_objects_accessed", 1.0))
        new_avg_b = max(500.0, (1 - alpha) * current_avg_b + alpha * min(obs_bytes, current_avg_b * 3.0))
        new_avg_o = max(1.0, (1 - alpha) * current_avg_o + alpha * min(obs_objs, current_avg_o * 3.0))

        known_ips = set(baseline.get("known_ips", set()))
        ip = activity.get("source_ip") or activity.get("sourceIp")
        if ip and not known_ips:
            known_ips.add(ip)

        resources = set(baseline.get("common_resources", set()))
        res = activity.get("resource_id") or activity.get("resourceId")
        if res:
            resources.add(res)

        updated = {
            **baseline,
            "average_bytes_transferred": round(new_avg_b, 2),
            "average_objects_accessed": round(new_avg_o, 2),
            "known_ips": known_ips,
            "common_resources": resources,
            "normal_event_count": int(baseline.get("normal_event_count", 10)) + 1,
        }
        self.baselines[user_id] = updated
        self.storage.upsert_baseline(user_id, updated)

    def freeze_user(self, user_id: str, reason: str = "High-risk anomaly detected") -> None:
        self.frozen_users.add(user_id)
        self.storage.set_user_frozen(user_id, reason)

    def unfreeze_user(self, user_id: str) -> None:
        self.frozen_users.discard(user_id)
        self.recent_activity.pop(user_id, None)
        self.storage.clear_user_frozen(user_id)

    def is_user_frozen(self, user_id: str) -> bool:
        if user_id in self.frozen_users:
            return True
        if self.storage.get_frozen_details(user_id):
            self.frozen_users.add(user_id)
            return True
        return False

    def grant_step_up(self, user_id: str, source_ip: str, ttl_minutes: int = 15) -> str:
        until = (datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)).isoformat()
        self.storage.grant_step_up(user_id, source_ip, until)
        return until

    def has_valid_step_up(self, user_id: str, source_ip: str) -> bool:
        return self.storage.has_valid_step_up(user_id, source_ip)

    def record_feedback(self, event: dict, verdict: str) -> dict:
        """Allows SOC analysts to mark false positives (adapting baseline) or confirm threats."""
        user_id = event.get("userId")
        source_ip = event.get("sourceIp")

        if verdict == "false_positive" and user_id:
            self.unfreeze_user(user_id)
            if source_ip:
                b = self.get_user_baseline(user_id)
                b.setdefault("known_ips", set()).add(source_ip)
                self.baselines[user_id] = b
                self.storage.upsert_baseline(user_id, b)
            self.update_baseline_on_normal(event)
            if event.get("incidentId"):
                self.storage.update_incident_status(event["incidentId"], "RESOLVED")
        elif verdict == "confirm_threat" and user_id:
            self.freeze_user(user_id, reason=f"Confirmed threat on event {event.get('eventId')}")
            if event.get("incidentId"):
                self.storage.update_incident_status(event["incidentId"], "CONTAINED")
        elif verdict == "unfreeze" and user_id:
            self.unfreeze_user(user_id)

        entry = self.storage.save_feedback(event.get("eventId", ""), user_id or "", verdict)
        self.feedback_log.append(entry)
        return entry
