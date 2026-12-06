import json
import os
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from app.feature_engineering.features import FeatureExtractor
from app.services.baseline_service import BaselineService
from app.services.detection_service import DetectionService
from app.services.scoring_service import ScoringService
from app.services.storage_service import StorageService

BASE_DIR = Path(__file__).resolve().parent


def generate_test_dataset():
    """Generates realistic multi-persona normal traffic + diverse attack scenarios."""
    rng = np.random.default_rng(100)
    data = []
    labels = []
    scenarios = []
    base_date = datetime(2026, 12, 5, 0, 0, 0)

    # 1. Normal developer & AngelOne brokerage events (240 normal)
    normal_profiles = [
        ("user-001", "developer", "bucket-dev", "10.0.0.10", 2048, 1, (9, 18), 60),
        ("trader-aarav", "retail_trader", "angelone-vault/contract-notes/cn.json", "103.21.58.12", 180000, 2, (9, 18), 60),
        ("trader-priya", "hni_trader", "angelone-vault/market-reports/nifty.json", "49.36.112.44", 250000, 3, (8, 20), 60),
        ("ops-vikram", "backoffice_admin", "angelone-vault/compliance-summary/eod.json", "10.10.2.15", 500000, 5, (9, 19), 60),
    ]
    for uid, role, res, ip, avg_b, avg_o, (hs, he), n in normal_profiles:
        for i in range(n):
            ts = base_date + timedelta(hours=int(rng.integers(hs, he + 1)), minutes=int(rng.integers(0, 60)))
            data.append(
                {
                    "timestamp": ts.isoformat(),
                    "user_id": uid,
                    "user_role": role,
                    "resource_id": res,
                    "resource_type": "S3",
                    "action": "GetObject",
                    "source_ip": ip,
                    "bytes_transferred": max(200, int(rng.normal(avg_b, avg_b * 0.15))),
                    "objects_accessed": max(1, int(rng.normal(avg_o, 0.5))),
                    "sensitive_resource": False,
                    "success": True,
                }
            )
            labels.append(0)
            scenarios.append("normal")

    # 2. Diverse Attack Scenarios (80 anomalies)
    # 2a. Account takeover (unusual hour + new IP + sensitive KYC)
    for i in range(25):
        ts = base_date + timedelta(hours=int(rng.integers(0, 5)), minutes=int(rng.integers(0, 60)))
        data.append(
            {
                "timestamp": ts.isoformat(),
                "user_id": "trader-aarav",
                "user_role": "retail_trader",
                "resource_id": "angelone-vault/kyc-docs/pan-aadhaar-bundle.json",
                "resource_type": "S3",
                "action": "GetObject",
                "source_ip": "185.220.101.45",
                "bytes_transferred": int(rng.integers(5000000, 150000000)),
                "objects_accessed": int(rng.integers(25, 120)),
                "sensitive_resource": True,
                "success": True,
            }
        )
        labels.append(1)
        scenarios.append("account_takeover")

    # 2b. Bulk insider KYC exfiltration
    for i in range(25):
        ts = base_date + timedelta(hours=int(rng.integers(10, 17)), minutes=int(rng.integers(0, 60)))
        data.append(
            {
                "timestamp": ts.isoformat(),
                "user_id": "ops-vikram",
                "user_role": "backoffice_admin",
                "resource_id": "angelone-vault/kyc-docs/pan-aadhaar-bundle.json",
                "resource_type": "S3",
                "action": "GetObject",
                "source_ip": "203.0.113.99",
                "bytes_transferred": int(rng.integers(2000000000, 8000000000)),
                "objects_accessed": int(rng.integers(800, 3000)),
                "sensitive_resource": True,
                "success": True,
            }
        )
        labels.append(1)
        scenarios.append("bulk_kyc_exfiltration")

    # 2c. Low-and-slow drip exfiltration (small sensitive reads every ~45 seconds)
    drip_start = datetime(2026, 12, 5, 14, 0, 0)
    for i in range(30):
        ts = drip_start + timedelta(seconds=i * 25)
        data.append(
            {
                "timestamp": ts.isoformat(),
                "user_id": "trader-priya",
                "user_role": "hni_trader",
                "resource_id": "angelone-vault/kyc-docs/pan-aadhaar-bundle.json",
                "resource_type": "S3",
                "action": "GetObject",
                "source_ip": "49.36.112.44",
                "bytes_transferred": 320000,
                "objects_accessed": 2,
                "sensitive_resource": True,
                "success": True,
            }
        )
        labels.append(1)
        scenarios.append("low_and_slow_drip")

    df = pd.DataFrame(data)
    data_dir = BASE_DIR / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    df.to_csv(data_dir / "test_activity.csv", index=False)
    return df, labels, scenarios


def _calc_metrics(y_true, y_pred, latencies_ms):
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / max(1, fp + tn)
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "fpr": round(float(fpr), 4),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
        "p50LatencyMs": round(float(np.percentile(latencies_ms, 50)), 2),
        "p95LatencyMs": round(float(np.percentile(latencies_ms, 95)), 2),
    }


def evaluate_model():
    df, y_true, _ = generate_test_dataset()
    model_path = str(BASE_DIR / "models" / "isolation_forest.joblib")
    if not os.path.exists(model_path):
        from train import train_model

        train_model(output_path=model_path)

    model = joblib.load(model_path)
    extractor = FeatureExtractor()
    scoring_service = ScoringService()

    with tempfile.TemporaryDirectory() as tmpdir:
        storage = StorageService(db_path=os.path.join(tmpdir, "eval.db"))
        baseline_service = BaselineService(storage=storage)

        y_pred_ml, y_pred_rules, y_pred_hybrid = [], [], []
        ml_latencies, rule_latencies, hybrid_latencies = [], [], []

        for _, row in df.iterrows():
            activity = row.to_dict()
            baseline = baseline_service.get_user_baseline(activity["user_id"])

            # 1. ML Only
            t0 = time.perf_counter()
            feats = extractor.extract_single(activity, baseline)
            df_feats = pd.DataFrame([feats])[extractor.feature_columns]
            raw_score = float(model.score_samples(df_feats)[0])
            ml_pred = bool(model.predict(df_feats)[0] == -1)
            ml_latencies.append((time.perf_counter() - t0) * 1000)
            y_pred_ml.append(1 if ml_pred else 0)

            # 2. Rules Only
            t1 = time.perf_counter()
            signals, _ = scoring_service.compute_signals_and_explanations(activity, baseline)
            rule_score = scoring_service.normalize_score(0.0, signals)
            rule_pred = rule_score >= 50
            rule_latencies.append((time.perf_counter() - t1) * 1000)
            y_pred_rules.append(1 if rule_pred else 0)

            # 3. Combined Hybrid + Sliding Window (unfreeze between rows so each event is evaluated cleanly)
            t2 = time.perf_counter()
            ws = baseline_service.record_and_get_window_stats(activity, window_minutes=5)
            rapid_burst = ws["sensitiveReadsInWindow"] >= 4 or ws["objectsInWindow"] >= 50
            if rapid_burst:
                signals["rapid_burst"] = True
            hybrid_feats = extractor.extract_single(activity, baseline, window_stats=ws)
            df_h = pd.DataFrame([hybrid_feats])[extractor.feature_columns]
            h_raw = float(model.score_samples(df_h)[0])
            h_ml = bool(model.predict(df_h)[0] == -1)
            final_score = scoring_service.normalize_score(h_raw, signals)
            if rapid_burst:
                final_score = min(100, max(final_score, 80))
            avg_b = max(1.0, float(baseline.get("average_bytes_transferred", 1000)))
            if not h_ml and not any(signals.values()) and activity["bytes_transferred"] <= avg_b * 5:
                final_score = min(final_score, 35)
            hybrid_pred = final_score >= 50 or h_ml
            hybrid_latencies.append((time.perf_counter() - t2) * 1000)
            y_pred_hybrid.append(1 if hybrid_pred else 0)

        # Measure full DetectionService response latency (including correlation + SQLite write)
        det_storage = StorageService(db_path=os.path.join(tmpdir, "eval_det.db"))
        det_service = DetectionService(model_path=model_path, storage=det_storage)
        e2e_latencies = []
        for idx, row in df.head(60).iterrows():
            det_service.baseline_service.unfreeze_user(row["user_id"])
            t3 = time.perf_counter()
            det_service.analyze(row.to_dict())
            e2e_latencies.append((time.perf_counter() - t3) * 1000)

    report = {
        "datasetSize": len(df),
        "normalEvents": y_true.count(0),
        "anomalyEvents": y_true.count(1),
        "isolationForestOnly": _calc_metrics(y_true, y_pred_ml, ml_latencies),
        "rulesOnly": _calc_metrics(y_true, y_pred_rules, rule_latencies),
        "combinedHybrid": _calc_metrics(y_true, y_pred_hybrid, hybrid_latencies),
        "endToEndResponseLatencyMs": {
            "p50": round(float(np.percentile(e2e_latencies, 50)), 2),
            "p95": round(float(np.percentile(e2e_latencies, 95)), 2),
        },
    }

    report_path = BASE_DIR / "data" / "evaluation_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("\n=== CloudSentinel Ablation Benchmark ===")
    for name in ("isolationForestOnly", "rulesOnly", "combinedHybrid"):
        m = report[name]
        print(
            f"{name:22s} | P={m['precision']:.3f} R={m['recall']:.3f} F1={m['f1']:.3f} "
            f"FPR={m['fpr']:.3f} | p50={m['p50LatencyMs']:.2f}ms p95={m['p95LatencyMs']:.2f}ms"
        )
    print(
        f"End-to-End Detection+Correlation+SQLite Latency: "
        f"p50={report['endToEndResponseLatencyMs']['p50']}ms, "
        f"p95={report['endToEndResponseLatencyMs']['p95']}ms"
    )
    return report


if __name__ == "__main__":
    evaluate_model()
