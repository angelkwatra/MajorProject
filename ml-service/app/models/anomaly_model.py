import joblib
import pandas as pd
import os

class AnomalyModel:
    def __init__(self, model_path: str):
        self.model_path = model_path
        self.model = None
        self._load_model()

    def _load_model(self):
        if os.path.exists(self.model_path):
            self.model = joblib.load(self.model_path)
        else:
            print(f"Warning: Model file {self.model_path} not found. Prediction will fail.")

    def predict(self, df_features: pd.DataFrame) -> dict:
        if not self.model:
            raise RuntimeError("Model is not loaded.")
        
        preds = self.model.predict(df_features)
        scores = self.model.score_samples(df_features)

        is_anomaly = [p == -1 for p in preds]

        return {
            "is_anomaly": is_anomaly,
            "scores": scores
        }
