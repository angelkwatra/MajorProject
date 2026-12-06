import os
import joblib
import pandas as pd


class AnomalyModel:
    def __init__(self, model_path: str):
        self.model_path = model_path
        self.model = None
        self._load_model()

    def _load_model(self):
        if os.path.exists(self.model_path):
            self.model = joblib.load(self.model_path)
            return

        print(f"Model file {self.model_path} not found. Auto-training baseline Isolation Forest...")
        try:
            from train import train_model

            trained_path = train_model(output_path=self.model_path)
            self.model = joblib.load(trained_path)
        except Exception as exc:
            print(f"Warning: Auto-training failed ({exc}). Prediction will fail.")

    def predict(self, df_features: pd.DataFrame) -> dict:
        if not self.model:
            raise RuntimeError("Model is not loaded.")

        preds = self.model.predict(df_features)
        scores = self.model.score_samples(df_features)

        is_anomaly = [p == -1 for p in preds]

        return {
            "is_anomaly": is_anomaly,
            "scores": scores,
        }
