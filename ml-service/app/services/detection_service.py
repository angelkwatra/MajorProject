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

    def analyze(self, activity: dict) -> dict:
        # Load baseline for user
        user_id = activity["user_id"]
        baseline = self.baseline_service.get_user_baseline(user_id)

        # Feature extraction
        features = self.feature_extractor.extract_single(activity, baseline)

        # Rule-based signals
        signals, explanations = self.scoring_service.compute_signals_and_explanations(activity, baseline)

        # ML Model Inference
        df_features = pd.DataFrame([features])
        
        try:
            model_results = self.anomaly_model.predict(df_features)
            raw_anomaly_score = float(model_results["scores"][0])
            is_ml_anomaly = bool(model_results["is_anomaly"][0])
        except Exception as e:
            # Fallback if model is not trained yet
            print(f"Model prediction failed: {e}")
            raw_anomaly_score = 0.0
            is_ml_anomaly = False

        # Normalize score (0-100)
        final_score = self.scoring_service.normalize_score(raw_anomaly_score, signals)
        
        # Final anomaly determination (combining rules and ML)
        is_anomaly = final_score > 75 or is_ml_anomaly

        # If it's an anomaly but no rules caught it, provide generic ML explanation
        if is_anomaly and not explanations:
            explanations.append("Statistical anomaly detected by Machine Learning model.")

        return {
            "userId": user_id,
            "anomalyScore": final_score,
            "isAnomaly": is_anomaly,
            "signals": {
                "newIp": signals.get("new_ip", False),
                "unusualHour": signals.get("unusual_hour", False),
                "massObjectAccess": signals.get("mass_object_access", False),
                "largeDataTransfer": signals.get("large_data_transfer", False),
                "sensitiveResourceAccess": signals.get("sensitive_resource_access", False)
            },
            "explanation": explanations,
            "model": {
                "name": "IsolationForest",
                "version": "v1"
            }
        }
