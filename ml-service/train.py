import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import joblib
import os
from sklearn.ensemble import IsolationForest
from app.feature_engineering.features import FeatureExtractor
from app.services.baseline_service import BaselineService

def generate_synthetic_data():
    """Generate mock normal activity dataset for baseline training."""
    np.random.seed(42)
    data = []
    base_time = datetime(2026, 1, 10, 9, 0, 0)
    
    for i in range(1000):
        # Normal working hours
        offset = timedelta(minutes=np.random.randint(0, 9 * 60))
        ts = base_time + offset + timedelta(days=np.random.randint(0, 10))
        
        # Normal data
        data.append({
            "timestamp": ts.isoformat(),
            "user_id": "user-001",
            "user_role": "developer",
            "resource_id": "bucket-dev",
            "resource_type": "S3",
            "action": "GetObject",
            "source_ip": "10.0.0.10" if np.random.rand() > 0.5 else "10.0.0.11",
            "bytes_transferred": int(np.random.normal(2048, 500)),
            "objects_accessed": int(np.random.normal(2, 1)),
            "sensitive_resource": False,
            "success": True
        })
        
    df = pd.DataFrame(data)
    
    os.makedirs('data', exist_ok=True)
    df.to_csv('data/normal_activity.csv', index=False)
    return df

def train_model():
    print("Generating synthetic data...")
    df = generate_synthetic_data()
    
    print("Extracting features...")
    baseline_service = BaselineService()
    extractor = FeatureExtractor()
    df_features = extractor.extract_batch(df, baseline_service.baselines)
    
    print("Training Isolation Forest...")
    # n_estimators=200 provides better stability than default 100.
    # contamination is low because this data is primarily normal baseline.
    model = IsolationForest(n_estimators=200, contamination=0.01, random_state=42)
    model.fit(df_features)
    
    os.makedirs('models', exist_ok=True)
    model_path = 'models/isolation_forest.joblib'
    joblib.dump(model, model_path)
    print(f"Model saved to {model_path}")

if __name__ == "__main__":
    train_model()
