import uuid
import pandas as pd
from app.models.anomaly_model import AnomalyModel
from app.services.baseline_service import BaselineService
from app.services.scoring_service import ScoringService
from app.feature_engineering.features import FeatureExtractor


class DetectionService:
    def __init__(self, model_path: str):
        self.anomaly_model = AnomalyModel(model_path)
        self.baseline_service = BaselineService()
        self.scoring_service = ScoringService()
        self.feature_extractor = FeatureExtractor()

    @staticmethod
    def _classify_data(activity: dict) -> str:
        resource = (activity.get("resource_id") or "").lower()
        if any(tag in resource for tag in ("kyc", "pan", "aadhaar", "customer-data")):
            return "PII_CRITICAL"
        if any(tag in resource for tag in ("contract-note", "ledger", "trade", "holdings", "portfolio")):
            return "FINANCIAL_HIGH"
        if activity.get("sensitive_resource"):
            return "CONFIDENTIAL"
        return "INTERNAL"

    def analyze(self, activity: dict) -> dict:
        user_id = activity["user_id"]
        baseline = self.baseline_service.get_user_baseline(user_id)
        was_frozen = self.baseline_service.is_user_frozen(user_id)

        # Feature extraction
        features = self.feature_extractor.extract_single(activity, baseline)

        # Rule-based signals
        signals, explanations = self.scoring_service.compute_signals_and_explanations(activity, baseline)

        # Sliding-window correlation for low-and-slow / burst sensitive exfiltration
        window_stats = self.baseline_service.record_and_get_window_stats(activity, window_minutes=5)
        rapid_burst = (
            window_stats["sensitiveReadsInWindow"] >= 4
            or window_stats["objectsInWindow"] >= 50
        )
        if rapid_burst:
            signals["rapid_burst"] = True
            explanations.append(
                f"Rapid sensitive access burst detected ({window_stats['sensitiveReadsInWindow']} sensitive reads / "
                f"{window_stats['objectsInWindow']} objects in 5m)."
            )

        # ML Model Inference
        df_features = pd.DataFrame([features])
        try:
            model_results = self.anomaly_model.predict(df_features)
            raw_anomaly_score = float(model_results["scores"][0])
            is_ml_anomaly = bool(model_results["is_anomaly"][0])
        except Exception as e:
            print(f"Model prediction failed: {e}")
            raw_anomaly_score = 0.0
            is_ml_anomaly = False

        # Normalize score (0-100)
        final_score = self.scoring_service.normalize_score(raw_anomaly_score, signals)
        if rapid_burst:
            final_score = min(100, max(final_score, 80))

        # Per-user baseline guard: if no rule signals fired, ML didn't flag an anomaly,
        # and transfer size is within the user's own normal baseline, keep score in ALLOW range.
        avg_bytes = max(1, baseline.get("average_bytes_transferred", 1000))
        if (
            not is_ml_anomaly
            and not any(signals.values())
            and int(activity.get("bytes_transferred", 0) or 0) <= avg_bytes * 5
        ):
            final_score = min(final_score, 35)

        if was_frozen:
            final_score = max(final_score, 95)
            explanations.insert(0, "User session is currently frozen by CloudSentinel SOAR policy.")

        is_anomaly = final_score > 75 or is_ml_anomaly or was_frozen

        if is_anomaly and not explanations:
            explanations.append("Statistical anomaly detected by Machine Learning model.")

        # Closed-loop SOAR response policy
        if was_frozen or final_score >= 80:
            policy_action = "BLOCK"
            if final_score >= 85:
                self.baseline_service.freeze_user(user_id)
        elif final_score >= 50 or is_anomaly:
            policy_action = "STEP_UP_OTP"
        else:
            policy_action = "ALLOW"

        return {
            "eventId": activity.get("event_id") or str(uuid.uuid4()),
            "timestamp": activity.get("timestamp"),
            "userId": user_id,
            "userRole": activity.get("user_role", "unknown"),
            "resourceId": activity.get("resource_id", "unknown"),
            "action": activity.get("action", "unknown"),
            "sourceIp": activity.get("source_ip", "unknown"),
            "bytesTransferred": int(activity.get("bytes_transferred", 0) or 0),
            "objectsAccessed": int(activity.get("objects_accessed", 1) or 1),
            "source": activity.get("source", "api"),
            "dataClassification": self._classify_data(activity),
            "anomalyScore": final_score,
            "isAnomaly": is_anomaly,
            "policyAction": policy_action,
            "frozen": self.baseline_service.is_user_frozen(user_id),
            "windowStats": window_stats,
            "signals": {
                "newIp": signals.get("new_ip", False),
                "unusualHour": signals.get("unusual_hour", False),
                "massObjectAccess": signals.get("mass_object_access", False),
                "largeDataTransfer": signals.get("large_data_transfer", False),
                "sensitiveResourceAccess": signals.get("sensitive_resource_access", False),
                "rapidBurst": signals.get("rapid_burst", False),
            },
            "explanation": explanations,
            "model": {
                "name": "IsolationForest",
                "version": "v2-realtime",
            },
        }
