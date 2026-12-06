from datetime import datetime
from typing import Optional
import numpy as np
import pandas as pd


class FeatureExtractor:
    def __init__(self):
        self.feature_columns = [
            "hour_deviation",
            "day_of_week",
            "bytes_ratio_log",
            "objects_ratio_log",
            "is_new_ip",
            "is_unusual_hour",
            "is_sensitive",
            "events_5m",
            "sensitive_reads_5m",
            "bytes_5m_ratio_log",
        ]

    @staticmethod
    def _parse_dt(timestamp_str: Optional[str]) -> datetime:
        if timestamp_str and timestamp_str.endswith("Z"):
            timestamp_str = timestamp_str[:-1] + "+00:00"
        return datetime.fromisoformat(timestamp_str) if timestamp_str else datetime.now()

    def extract_single(
        self, activity: dict, baseline: dict, window_stats: Optional[dict] = None
    ) -> dict:
        dt = self._parse_dt(activity.get("timestamp"))
        hour = dt.hour
        day_of_week = dt.weekday()

        normal_start, normal_end = baseline.get("normal_hours", (9, 18))
        if hour < normal_start:
            hour_deviation = normal_start - hour
        elif hour > normal_end:
            hour_deviation = hour - normal_end
        else:
            hour_deviation = 0

        is_unusual_hour = 1 if hour_deviation > 0 else 0
        known_ips = baseline.get("known_ips") or set()
        source_ip = activity.get("source_ip")
        is_new_ip = 1 if (source_ip and known_ips and source_ip not in known_ips) else 0
        is_sensitive = 1 if activity.get("sensitive_resource") else 0

        avg_bytes = max(1.0, float(baseline.get("average_bytes_transferred", 1000) or 1000))
        avg_objects = max(1.0, float(baseline.get("average_objects_accessed", 1) or 1))
        bytes_transferred = max(0.0, float(activity.get("bytes_transferred", 0) or 0))
        objects_accessed = max(0.0, float(activity.get("objects_accessed", 0) or 0))

        bytes_ratio_log = float(np.log1p(bytes_transferred / avg_bytes))
        objects_ratio_log = float(np.log1p(objects_accessed / avg_objects))

        ws = window_stats or {}
        events_5m = int(ws.get("eventsInWindow", 1))
        sensitive_reads_5m = int(ws.get("sensitiveReadsInWindow", is_sensitive))
        bytes_5m = max(bytes_transferred, float(ws.get("bytesInWindow", bytes_transferred)))
        bytes_5m_ratio_log = float(np.log1p(bytes_5m / avg_bytes))

        return {
            "hour_deviation": hour_deviation,
            "day_of_week": day_of_week,
            "bytes_ratio_log": bytes_ratio_log,
            "objects_ratio_log": objects_ratio_log,
            "is_new_ip": is_new_ip,
            "is_unusual_hour": is_unusual_hour,
            "is_sensitive": is_sensitive,
            "events_5m": events_5m,
            "sensitive_reads_5m": sensitive_reads_5m,
            "bytes_5m_ratio_log": bytes_5m_ratio_log,
        }

    def extract_batch(self, df: pd.DataFrame, baselines: dict) -> pd.DataFrame:
        features_list = []
        for _, row in df.iterrows():
            activity = row.to_dict()
            baseline = baselines.get(activity["user_id"], {})
            features_list.append(self.extract_single(activity, baseline))
        return pd.DataFrame(features_list)[self.feature_columns]
