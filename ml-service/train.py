from datetime import datetime, timedelta
from pathlib import Path
import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from app.feature_engineering.features import FeatureExtractor
from app.services.baseline_service import DEFAULT_BASELINES

BASE_DIR = Path(__file__).resolve().parent


def generate_synthetic_data() -> pd.DataFrame:
    """Generate representative multi-persona normal activity across developer & AngelOne brokerage personas."""
    rng = np.random.default_rng(42)
    data = []
    base_date = datetime(2026, 12, 1, 0, 0, 0)

    personas = [
        ("user-001", "developer", "bucket-dev", "S3", "GetObject", ["10.0.0.10", "10.0.0.11"], 2048, 1, (9, 18), 600),
        ("trader-aarav", "retail_trader", "angelone-vault/contract-notes/cn.json", "S3", "GetObject", ["103.21.58.12", "127.0.0.1"], 180000, 2, (9, 18), 600),
        ("trader-priya", "hni_trader", "angelone-vault/market-reports/nifty.json", "S3", "GetObject", ["49.36.112.44", "127.0.0.1"], 250000, 3, (8, 20), 400),
        ("ops-vikram", "backoffice_admin", "angelone-vault/compliance-summary/eod.json", "S3", "GetObject", ["10.10.2.15", "127.0.0.1"], 500000, 5, (9, 19), 400),
    ]

    for uid, role, res, rtype, action, ips, avg_b, avg_o, (h_start, h_end), count in personas:
        for _ in range(count):
            day_offset = int(rng.integers(0, 14))
            hour = int(rng.integers(h_start, h_end + 1))
            minute = int(rng.integers(0, 60))
            ts = base_date + timedelta(days=day_offset, hours=hour, minutes=minute)
            bytes_val = max(256, int(rng.normal(avg_b, avg_b * 0.2)))
            objs_val = max(1, int(rng.normal(avg_o, 0.8)))

            data.append(
                {
                    "timestamp": ts.isoformat(),
                    "user_id": uid,
                    "user_role": role,
                    "resource_id": res,
                    "resource_type": rtype,
                    "action": action,
                    "source_ip": str(rng.choice(ips)),
                    "bytes_transferred": bytes_val,
                    "objects_accessed": objs_val,
                    "sensitive_resource": False,
                    "success": True,
                }
            )

    df = pd.DataFrame(data)
    data_dir = BASE_DIR / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    df.to_csv(data_dir / "normal_activity.csv", index=False)
    return df


def train_model(output_path: str = None) -> str:
    print("Generating representative multi-persona training data...")
    df = generate_synthetic_data()

    print("Extracting baseline-normalized features...")
    extractor = FeatureExtractor()
    rng = np.random.default_rng(123)
    features_rows = []
    for _, row in df.iterrows():
        act = row.to_dict()
        # Simulate normal 1-5 request bursts within 5 minutes (e.g. placing multiple trades)
        normal_events_5m = int(rng.integers(1, 6))
        ws = {
            "eventsInWindow": normal_events_5m,
            "sensitiveReadsInWindow": 0,
            "bytesInWindow": act["bytes_transferred"] * normal_events_5m,
        }
        features_rows.append(extractor.extract_single(act, DEFAULT_BASELINES[act["user_id"]], window_stats=ws))
    df_features = pd.DataFrame(features_rows)[extractor.feature_columns]

    print("Training Isolation Forest...")
    model = IsolationForest(n_estimators=200, contamination=0.01, random_state=42)
    model.fit(df_features)

    target_path = Path(output_path) if output_path else (BASE_DIR / "models" / "isolation_forest.joblib")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, target_path)
    print(f"Model saved to {target_path} ({len(df_features)} rows, {len(df_features.columns)} features)")
    return str(target_path)


if __name__ == "__main__":
    train_model()
