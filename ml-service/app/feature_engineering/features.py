from datetime import datetime
import pandas as pd
import numpy as np

class FeatureExtractor:
    def __init__(self):
        self.feature_columns = [
            "hour_of_day",
            "day_of_week",
            "bytes_transferred",
            "objects_accessed",
            "is_new_ip",
            "is_unusual_hour",
            "is_sensitive"
        ]

    def extract_single(self, activity: dict, baseline: dict) -> dict:
        timestamp_str = activity.get("timestamp")
        if timestamp_str and timestamp_str.endswith("Z"):
            timestamp_str = timestamp_str[:-1] + "+00:00"
        dt = datetime.fromisoformat(timestamp_str) if timestamp_str else datetime.now()
        
        hour = dt.hour
        day_of_week = dt.weekday()
        
        is_new_ip = 1 if activity.get("source_ip") and baseline.get("known_ips") and activity.get("source_ip") not in baseline["known_ips"] else 0
        normal_start, normal_end = baseline.get("normal_hours", (9, 18))
        is_unusual_hour = 1 if hour < normal_start or hour > normal_end else 0
        is_sensitive = 1 if activity.get("sensitive_resource") else 0

        features = {
            "hour_of_day": hour,
            "day_of_week": day_of_week,
            "bytes_transferred": activity.get("bytes_transferred", 0),
            "objects_accessed": activity.get("objects_accessed", 0),
            "is_new_ip": is_new_ip,
            "is_unusual_hour": is_unusual_hour,
            "is_sensitive": is_sensitive
        }

        return features
    
    def extract_batch(self, df: pd.DataFrame, baselines: dict) -> pd.DataFrame:
        features_list = []
        for _, row in df.iterrows():
            activity = row.to_dict()
            baseline = baselines.get(activity["user_id"], {})
            features = self.extract_single(activity, baseline)
            features_list.append(features)
        
        return pd.DataFrame(features_list)
