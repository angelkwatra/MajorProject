from datetime import datetime
from typing import Dict, List, Tuple


class ScoringService:
    def __init__(self):
        self.mass_object_threshold = 100
        self.large_data_threshold = 1000

    @staticmethod
    def _parse_hour(timestamp_str: str) -> int:
        if timestamp_str and timestamp_str.endswith("Z"):
            timestamp_str = timestamp_str[:-1] + "+00:00"
        dt = datetime.fromisoformat(timestamp_str)
        return dt.hour

    def compute_signals_and_explanations(self, activity: dict, baseline: dict) -> Tuple[Dict[str, bool], List[str]]:
        signals = {
            "new_ip": False,
            "unusual_hour": False,
            "mass_object_access": False,
            "large_data_transfer": False,
            "sensitive_resource_access": False,
        }
        explanations: List[str] = []

        # 1. New IP
        source_ip = activity.get("source_ip", "")
        if source_ip and baseline.get("known_ips") and source_ip not in baseline["known_ips"]:
            signals["new_ip"] = True
            explanations.append("A previously unseen source IP was detected.")

        # 2. Unusual Hour
        timestamp_str = activity.get("timestamp")
        try:
            hour = self._parse_hour(timestamp_str)
            normal_start, normal_end = baseline.get("normal_hours", (9, 18))
            if hour < normal_start or hour > normal_end:
                signals["unusual_hour"] = True
                explanations.append("Activity occurred outside the user's normal access hours.")
        except Exception:
            pass

        # 3. Mass Object Access
        objects_accessed = activity.get("objects_accessed", 0)
        avg_objs = max(1, baseline.get("average_objects_accessed", 1))
        if objects_accessed > avg_objs * self.mass_object_threshold:
            signals["mass_object_access"] = True
            explanations.append("Object access volume is significantly above baseline.")

        # 4. Large Data Transfer
        bytes_transferred = activity.get("bytes_transferred", 0)
        avg_bytes = max(1, baseline.get("average_bytes_transferred", 1000))
        if bytes_transferred > avg_bytes * self.large_data_threshold:
            signals["large_data_transfer"] = True
            explanations.append("Data transfer volume is significantly above baseline.")

        # 5. Sensitive Resource Access
        if activity.get("sensitive_resource") is True:
            signals["sensitive_resource_access"] = True
            explanations.append("A sensitive resource was accessed.")

        return signals, explanations

    def compute_feature_attributions(self, activity: dict, baseline: dict, window_stats: dict) -> List[str]:
        """Produces quantitative baseline comparisons for analyst explainability."""
        attributions: List[str] = []
        avg_bytes = max(1.0, float(baseline.get("average_bytes_transferred", 1000) or 1000))
        avg_objs = max(1.0, float(baseline.get("average_objects_accessed", 1) or 1))
        bytes_val = float(activity.get("bytes_transferred", 0) or 0)
        objs_val = float(activity.get("objects_accessed", 0) or 0)

        if bytes_val > avg_bytes * 5:
            attributions.append(f"Bytes transferred ({int(bytes_val):,}) is {bytes_val / avg_bytes:,.1f}x user baseline ({int(avg_bytes):,}).")
        if objs_val > avg_objs * 5:
            attributions.append(f"Objects accessed ({int(objs_val):,}) is {objs_val / avg_objs:,.1f}x user baseline ({avg_objs:.1f}).")

        try:
            hour = self._parse_hour(activity.get("timestamp", ""))
            normal_start, normal_end = baseline.get("normal_hours", (9, 18))
            if hour < normal_start or hour > normal_end:
                attributions.append(f"Access hour ({hour:02d}:00) is outside user baseline window ({normal_start:02d}:00-{normal_end:02d}:00).")
        except Exception:
            pass

        source_ip = activity.get("source_ip", "")
        known_ips = baseline.get("known_ips") or set()
        if source_ip and known_ips and source_ip not in known_ips:
            attributions.append(f"Source IP {source_ip} is absent from {len(known_ips)} trusted IP(s).")

        if window_stats.get("sensitiveReadsInWindow", 0) >= 2:
            attributions.append(
                f"5-minute window: {window_stats['eventsInWindow']} events, "
                f"{window_stats['sensitiveReadsInWindow']} sensitive reads, "
                f"{window_stats['objectsInWindow']} objects."
            )
        return attributions

    def normalize_score(self, raw_anomaly_score: float, signals: dict) -> int:
        """Translates Isolation Forest's score and rule-based signals into a 0-100 scale."""
        positive_score = -raw_anomaly_score
        normalized_ml = max(0, min(100, int((positive_score - 0.4) * 333)))

        signal_penalty = 0
        if signals.get("new_ip"):
            signal_penalty += 25
        if signals.get("unusual_hour"):
            signal_penalty += 20
        if signals.get("mass_object_access"):
            signal_penalty += 45
        if signals.get("large_data_transfer"):
            signal_penalty += 45
        if signals.get("sensitive_resource_access"):
            signal_penalty += 25
        if signals.get("rapid_burst"):
            signal_penalty += 35

        return min(100, max(normalized_ml, signal_penalty))
