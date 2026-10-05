import pandas as pd
import numpy as np
import os
import joblib
from datetime import datetime, timedelta
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix
from app.feature_engineering.features import FeatureExtractor
from app.services.baseline_service import BaselineService
from app.services.scoring_service import ScoringService

def generate_test_data():
    np.random.seed(100)
    data = []
    labels = []
    base_time = datetime(2026, 1, 10, 9, 0, 0)
    
    # Generate 200 normal events
    for _ in range(200):
        offset = timedelta(minutes=np.random.randint(0, 9 * 60))
        data.append({
            "timestamp": (base_time + offset).isoformat(),
            "user_id": "user-001",
            "user_role": "developer",
            "resource_id": "bucket-dev",
            "resource_type": "S3",
            "action": "GetObject",
            "source_ip": "10.0.0.10",
            "bytes_transferred": int(np.random.normal(2048, 500)),
            "objects_accessed": int(np.random.normal(2, 1)),
            "sensitive_resource": False,
            "success": True
        })
        labels.append(0) # 0 = Normal
        
    # Generate 50 anomalous events (mixed types)
    for _ in range(50):
        data.append({
            "timestamp": "2026-01-10T02:30:00", # Unusual hour
            "user_id": "user-001",
            "user_role": "developer",
            "resource_id": "customer-data",
            "resource_type": "S3",
            "action": "GetObject",
            "source_ip": "203.0.113.50", # New IP
            "bytes_transferred": 8000000000, # Mass download
            "objects_accessed": 2500,
            "sensitive_resource": True, # Sensitive
            "success": True
        })
        labels.append(1) # 1 = Anomaly
        
    df = pd.DataFrame(data)
    os.makedirs('data', exist_ok=True)
    df.to_csv('data/test_activity.csv', index=False)
    return df, labels

def evaluate_model():
    print("Generating test data...")
    df, y_true = generate_test_data()
    
    print("Loading services...")
    baseline_service = BaselineService()
    scoring_service = ScoringService()
    extractor = FeatureExtractor()
    
    model_path = 'models/isolation_forest.joblib'
    if not os.path.exists(model_path):
        print(f"Model not found at {model_path}. Please run train.py first.")
        return
        
    model = joblib.load(model_path)
    
    y_pred_ml_only = []
    y_pred_combined = []
    
    for i, row in df.iterrows():
        activity = row.to_dict()
        baseline = baseline_service.get_user_baseline(activity["user_id"])
        
        # ML Prediction
        features = extractor.extract_single(activity, baseline)
        df_features = pd.DataFrame([features])
        
        raw_anomaly_score = model.score_samples(df_features)[0]
        ml_prediction = model.predict(df_features)[0] == -1
        y_pred_ml_only.append(1 if ml_prediction else 0)
        
        # Rules Evaluation
        signals, _ = scoring_service.compute_signals_and_explanations(activity, baseline)
        final_score = scoring_service.normalize_score(raw_anomaly_score, signals)
        
        combined_prediction = (final_score > 75) or ml_prediction
        y_pred_combined.append(1 if combined_prediction else 0)

    print("\n--- Evaluation Results (Combined ML + Rules) ---")
    print(f"Precision: {precision_score(y_true, y_pred_combined):.2f}")
    print(f"Recall: {recall_score(y_true, y_pred_combined):.2f}")
    print(f"F1-Score: {f1_score(y_true, y_pred_combined):.2f}")
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_true, y_pred_combined))
    
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred_combined).ravel()
    fpr = fp / (fp + tn)
    print(f"False Positive Rate: {fpr:.4f}")
    
    print("\nLimitations of Synthetic Data:")
    print("- Synthetic data often perfectly separates clusters, leading to artificially high metrics (e.g., F1=1.0).")
    print("- Real CloudTrail data has noise, shared IPs, and overlapping access patterns.")
    print("- The baseline is mocked in-memory; a real implementation requires a persistent rolling window.")

if __name__ == "__main__":
    evaluate_model()
