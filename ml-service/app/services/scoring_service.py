from typing import Tuple, Dict, List
from datetime import datetime

class ScoringService:
    def __init__(self):
        self.mass_object_threshold = 100
        self.large_data_threshold = 1000

    def compute_signals_and_explanations(self, activity: dict, baseline: dict) -> Tuple[Dict[str, bool], List[str]]:
        signals = {
            "new_ip": False,
            "unusual_hour": False,
            "mass_object_access": False,
            "large_data_transfer": False,
            "sensitive_resource_access": False
        }
        explanations = []

        # 1. New IP
        source_ip = activity.get("source_ip", "")
        if source_ip and baseline.get("known_ips") and source_ip not in baseline["known_ips"]:
            signals["new_ip"] = True
            explanations.append("A previously unseen source IP was detected.")

        # 2. Unusual Hour
        timestamp_str = activity.get("timestamp")
        try:
            if timestamp_str and timestamp_str.endswith("Z"):
                timestamp_str = timestamp_str[:-1] + "+00:00"
            dt = datetime.fromisoformat(timestamp_str)
            hour = dt.hour
            normal_start, normal_end = baseline.get("normal_hours", (9, 18))
            if hour < normal_start or hour > normal_end:
                signals["unusual_hour"] = True
                explanations.append("Activity occurred outside the user's normal access hours.")
        except Exception:
            pass

        # 3. Mass Object Access
        objects_accessed = activity.get("objects_accessed", 0)
        avg_objs = baseline.get("average_objects_accessed", 1)
        if objects_accessed > avg_objs * self.mass_object_threshold:
            signals["mass_object_access"] = True
            explanations.append("Object access volume is significantly above baseline.")

        # 4. Large Data Transfer
        bytes_transferred = activity.get("bytes_transferred", 0)
        avg_bytes = baseline.get("average_bytes_transferred", 1000)
        if bytes_transferred > avg_bytes * self.large_data_threshold:
            signals["large_data_transfer"] = True
            explanations.append("Data transfer volume is significantly above baseline.")

        # 5. Sensitive Resource Access
        if activity.get("sensitive_resource") is True:
            signals["sensitive_resource_access"] = True
            explanations.append("A sensitive resource was accessed.")

        return signals, explanations

    def normalize_score(self, raw_anomaly_score: float, signals: dict) -> int:
        """
        Translates Isolation Forest's score and rule-based signals into a 0-100 scale.
        """
        # score_samples returns negative values where closer to -1 is anomalous.
        positive_score = -raw_anomaly_score
        
        # Map roughly [0.4, 0.7] to [0, 100]
        normalized_ml = max(0, min(100, int((positive_score - 0.4) * 333)))
        
        # Penalties for deterministic signals
        signal_penalty = 0
        if signals.get("new_ip"): signal_penalty += 15
        if signals.get("unusual_hour"): signal_penalty += 15
        if signals.get("mass_object_access"): signal_penalty += 40
        if signals.get("large_data_transfer"): signal_penalty += 40
        if signals.get("sensitive_resource_access"): signal_penalty += 20

        # Maximum of ML score or Rule-based penalty
        final_score = min(100, max(normalized_ml, signal_penalty))
        return final_score
