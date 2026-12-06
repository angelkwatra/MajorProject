import time
import uuid
from typing import Optional
import pandas as pd
from app.feature_engineering.features import FeatureExtractor
from app.models.anomaly_model import AnomalyModel
from app.services.baseline_service import BaselineService
from app.services.containment_service import ContainmentService
from app.services.correlation_service import IncidentCorrelationService
from app.services.scoring_service import ScoringService
from app.services.storage_service import StorageService


class DetectionService:
    def __init__(self, model_path: str, storage: Optional[StorageService] = None):
        self.storage = storage or StorageService()
        self.anomaly_model = AnomalyModel(model_path)
        self.baseline_service = BaselineService(storage=self.storage)
        self.scoring_service = ScoringService()
        self.feature_extractor = FeatureExtractor()
        self.containment_service = ContainmentService()
        self.correlation_service = IncidentCorrelationService(self.storage, self.containment_service)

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
        t0 = time.perf_counter()
        user_id = activity["user_id"]
        source_ip = activity.get("source_ip", "unknown")
        baseline = self.baseline_service.get_user_baseline(user_id)
        was_frozen = self.baseline_service.is_user_frozen(user_id)
        step_up_verified = self.baseline_service.has_valid_step_up(user_id, source_ip)

        # Rule-based signals & rolling 5m window
        signals, explanations = self.scoring_service.compute_signals_and_explanations(activity, baseline)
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

        # Baseline-normalized + window feature extraction
        features = self.feature_extractor.extract_single(activity, baseline, window_stats=window_stats)
        df_features = pd.DataFrame([features])[self.feature_extractor.feature_columns]

        try:
            model_results = self.anomaly_model.predict(df_features)
            raw_anomaly_score = float(model_results["scores"][0])
            is_ml_anomaly = bool(model_results["is_anomaly"][0])
        except Exception as e:
            print(f"Model prediction failed: {e}")
            raw_anomaly_score = 0.0
            is_ml_anomaly = False

        final_score = self.scoring_service.normalize_score(raw_anomaly_score, signals)
        if signals.get("sensitive_resource_access") and not step_up_verified:
            final_score = max(final_score, 55)
        if rapid_burst:
            final_score = min(100, max(final_score, 80))

        # Per-user baseline guard: normal non-sensitive activity within user's byte/object/rate bounds
        avg_bytes = max(1.0, float(baseline.get("average_bytes_transferred", 1000) or 1000))
        avg_objs = max(1.0, float(baseline.get("average_objects_accessed", 1) or 1))
        if (
            not was_frozen
            and not any(signals.values())
            and int(activity.get("bytes_transferred", 0) or 0) <= avg_bytes * 5
            and int(activity.get("objects_accessed", 1) or 1) <= avg_objs * 5
            and window_stats["eventsInWindow"] < 15
        ):
            final_score = min(final_score, 35)
            is_ml_anomaly = False

        if was_frozen:
            final_score = max(final_score, 95)
            explanations.insert(0, "User session is currently frozen by CloudSentinel SOAR policy.")

        is_anomaly = final_score > 75 or is_ml_anomaly or was_frozen

        # Step-Up OTP clearance: allows verified low/medium risk actions without infinite re-prompting,
        # while still strictly blocking mass exfiltration, rapid bursts, or frozen sessions.
        severe_exfil = bool(
            signals.get("mass_object_access")
            or signals.get("large_data_transfer")
            or signals.get("rapid_burst")
            or was_frozen
        )
        if step_up_verified and not severe_exfil and final_score < 80:
            policy_action = "ALLOW"
            is_anomaly = False
            explanations.append("Step-Up OTP verified for this session and IP.")
        elif was_frozen or final_score >= 80:
            policy_action = "BLOCK"
            if final_score >= 85 and not was_frozen:
                self.baseline_service.freeze_user(
                    user_id,
                    reason="; ".join(explanations[:2]) or "Critical risk score >= 85",
                )
        elif final_score >= 50 or is_anomaly:
            policy_action = "STEP_UP_OTP"
        else:
            policy_action = "ALLOW"

        if is_anomaly and not explanations:
            explanations.append("Statistical anomaly detected by Machine Learning model.")

        data_class = self._classify_data(activity)
        feature_attributions = self.scoring_service.compute_feature_attributions(activity, baseline, window_stats)
        recommendations = self.containment_service.build_recommendations(
            {**activity, "data_classification": data_class},
            signals,
            policy_action,
        )

        detection_latency_ms = round((time.perf_counter() - t0) * 1000, 2)

        result = {
            "eventId": activity.get("event_id") or str(uuid.uuid4()),
            "incidentId": None,
            "timestamp": activity.get("timestamp"),
            "userId": user_id,
            "userRole": activity.get("user_role", "unknown"),
            "resourceId": activity.get("resource_id", "unknown"),
            "action": activity.get("action", "unknown"),
            "sourceIp": source_ip,
            "bytesTransferred": int(activity.get("bytes_transferred", 0) or 0),
            "objectsAccessed": int(activity.get("objects_accessed", 1) or 1),
            "source": activity.get("source", "api"),
            "dataClassification": data_class,
            "anomalyScore": final_score,
            "isAnomaly": is_anomaly,
            "policyAction": policy_action,
            "frozen": self.baseline_service.is_user_frozen(user_id),
            "detectionLatencyMs": detection_latency_ms,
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
            "featureAttributions": feature_attributions,
            "recommendedActions": recommendations,
            "model": {
                "name": "IsolationForest",
                "version": "v3-normalized-ueba",
            },
        }

        incident = self.correlation_service.correlate_event(result)
        if incident:
            result["incidentId"] = incident["incidentId"]

        self.storage.save_event(result)

        if policy_action == "ALLOW" and not is_anomaly:
            self.baseline_service.update_baseline_on_normal(activity)

        return result
