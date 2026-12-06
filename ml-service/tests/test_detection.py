import pytest
from app.services.detection_service import DetectionService
from app.services.storage_service import StorageService
import os
import subprocess
import sys

@pytest.fixture(scope="session", autouse=True)
def setup_model():
    # Make sure we have a trained model before testing
    train_script = os.path.join(os.path.dirname(__file__), '../train.py')
    subprocess.run([sys.executable, train_script], check=True)

@pytest.fixture
def detection_service(tmp_path):
    model_path = os.path.join(os.path.dirname(__file__), '../models/isolation_forest.joblib')
    storage = StorageService(db_path=str(tmp_path / "test_cloudsentinel.db"))
    return DetectionService(model_path, storage=storage)

def test_normal_activity(detection_service):
    activity = {
        "timestamp": "2026-01-10T10:15:00",
        "user_id": "user-001",
        "user_role": "developer",
        "resource_id": "bucket-dev",
        "resource_type": "S3",
        "action": "GetObject",
        "source_ip": "10.0.0.10",
        "bytes_transferred": 2048,
        "objects_accessed": 1,
        "sensitive_resource": False,
        "success": True
    }
    
    result = detection_service.analyze(activity)
    assert result["isAnomaly"] is False
    assert result["anomalyScore"] < 50

def test_new_ip_anomaly(detection_service):
    activity = {
        "timestamp": "2026-01-10T10:15:00",
        "user_id": "user-001",
        "user_role": "developer",
        "resource_id": "bucket-dev",
        "resource_type": "S3",
        "action": "GetObject",
        "source_ip": "203.0.113.50", # New IP
        "bytes_transferred": 2048,
        "objects_accessed": 1,
        "sensitive_resource": False,
        "success": True
    }
    
    result = detection_service.analyze(activity)
    assert result["signals"]["newIp"] is True
    assert "A previously unseen source IP was detected." in result["explanation"]

def test_unusual_hour(detection_service):
    activity = {
        "timestamp": "2026-01-10T02:30:00", # 2:30 AM
        "user_id": "user-001",
        "user_role": "developer",
        "resource_id": "bucket-dev",
        "resource_type": "S3",
        "action": "GetObject",
        "source_ip": "10.0.0.10",
        "bytes_transferred": 2048,
        "objects_accessed": 1,
        "sensitive_resource": False,
        "success": True
    }
    
    result = detection_service.analyze(activity)
    assert result["signals"]["unusualHour"] is True

def test_mass_download_anomaly(detection_service):
    activity = {
        "timestamp": "2026-01-10T10:15:00",
        "user_id": "user-001",
        "user_role": "developer",
        "resource_id": "bucket-dev",
        "resource_type": "S3",
        "action": "GetObject",
        "source_ip": "10.0.0.10",
        "bytes_transferred": 8000000000,
        "objects_accessed": 2500,
        "sensitive_resource": False,
        "success": True
    }
    
    result = detection_service.analyze(activity)
    assert result["signals"]["massObjectAccess"] is True
    assert result["signals"]["largeDataTransfer"] is True
    assert result["isAnomaly"] is True

def test_combined_suspicious_behavior(detection_service):
    activity = {
        "timestamp": "2026-01-10T02:30:00",
        "user_id": "user-001",
        "user_role": "developer",
        "resource_id": "customer-data",
        "resource_type": "S3",
        "action": "GetObject",
        "source_ip": "203.0.113.50",
        "bytes_transferred": 8000000000,
        "objects_accessed": 2500,
        "sensitive_resource": True,
        "success": True
    }
    
    result = detection_service.analyze(activity)
    assert result["isAnomaly"] is True
    assert result["anomalyScore"] > 75
    # Should trigger almost all signals
    assert result["signals"]["newIp"] is True
    assert result["signals"]["unusualHour"] is True
    assert result["signals"]["massObjectAccess"] is True
    assert result["signals"]["largeDataTransfer"] is True
    assert result["signals"]["sensitiveResourceAccess"] is True


def test_angelone_normal_contract_note(detection_service):
    activity = {
        "timestamp": "2026-12-05T11:30:00",
        "user_id": "trader-aarav",
        "user_role": "retail_trader",
        "resource_id": "angelone-vault/contract-notes/2026-12-contract-note.json",
        "resource_type": "S3",
        "action": "GetObject",
        "source_ip": "103.21.58.12",
        "bytes_transferred": 150000,
        "objects_accessed": 1,
        "sensitive_resource": False,
        "success": True,
        "source": "angelone-realtime",
    }

    result = detection_service.analyze(activity)
    assert result["isAnomaly"] is False
    assert result["policyAction"] == "ALLOW"
    assert result["dataClassification"] == "FINANCIAL_HIGH"


def test_rapid_burst_low_and_slow_detection(detection_service):
    for idx in range(4):
        activity = {
            "timestamp": f"2026-12-05T11:3{idx}:00",
            "user_id": "trader-priya",
            "user_role": "hni_trader",
            "resource_id": "angelone-vault/kyc-docs/pan-aadhaar-bundle.json",
            "resource_type": "S3",
            "action": "GetObject",
            "source_ip": "49.36.112.44",
            "bytes_transferred": 200000,
            "objects_accessed": 1,
            "sensitive_resource": True,
            "success": True,
            "source": "angelone-realtime",
        }
        result = detection_service.analyze(activity)

    assert result["signals"]["rapidBurst"] is True
    assert result["isAnomaly"] is True
    assert result["policyAction"] == "BLOCK"
    assert result["dataClassification"] == "PII_CRITICAL"


def test_soar_freeze_and_false_positive_feedback(detection_service):
    from app.services.stream_service import EventStreamManager

    stream = EventStreamManager(storage=detection_service.storage)
    activity = {
        "timestamp": "2026-12-05T02:30:00",
        "user_id": "ops-vikram",
        "user_role": "backoffice_admin",
        "resource_id": "angelone-vault/kyc-docs/pan-aadhaar-bundle.json",
        "resource_type": "S3",
        "action": "GetObject",
        "source_ip": "198.51.100.42",
        "bytes_transferred": 5000000000,
        "objects_accessed": 1500,
        "sensitive_resource": True,
        "success": True,
        "source": "angelone-realtime",
    }
    res = detection_service.analyze(activity)
    stream.publish(res)
    assert res["frozen"] is True
    assert res["incidentId"] is not None
    assert len(res["recommendedActions"]) >= 1
    assert detection_service.baseline_service.is_user_frozen("ops-vikram") is True

    detection_service.baseline_service.record_feedback(res, "false_positive")
    assert detection_service.baseline_service.is_user_frozen("ops-vikram") is False
    assert "198.51.100.42" in detection_service.baseline_service.get_user_baseline("ops-vikram")["known_ips"]
    assert stream.get_stats()["totalAnomalies"] == 1


def test_sqlite_persistence_and_incident_correlation(tmp_path):
    from app.services.stream_service import EventStreamManager

    db_file = str(tmp_path / "persist.db")
    model_path = os.path.join(os.path.dirname(__file__), "../models/isolation_forest.joblib")

    svc1 = DetectionService(model_path, storage=StorageService(db_path=db_file))
    ev1 = svc1.analyze(
        {
            "timestamp": "2026-12-06T02:10:00",
            "user_id": "trader-aarav",
            "user_role": "retail_trader",
            "resource_id": "angelone-vault/kyc-docs/pan-aadhaar-bundle.json",
            "resource_type": "S3",
            "action": "GetObject",
            "source_ip": "185.220.101.45",
            "bytes_transferred": 240000,
            "objects_accessed": 1,
            "sensitive_resource": True,
            "success": True,
            "source": "angelone-realtime",
        }
    )
    ev2 = svc1.analyze(
        {
            "timestamp": "2026-12-06T02:15:00",
            "user_id": "trader-aarav",
            "user_role": "retail_trader",
            "resource_id": "angelone-vault/kyc-docs/pan-aadhaar-bundle.json",
            "resource_type": "S3",
            "action": "GetObject",
            "source_ip": "185.220.101.45",
            "bytes_transferred": 6000000000,
            "objects_accessed": 2000,
            "sensitive_resource": True,
            "success": True,
            "source": "angelone-realtime",
        }
    )
    assert ev1["incidentId"] == ev2["incidentId"]

    # Simulate service restart using a brand new StorageService & EventStreamManager on same DB
    svc2 = DetectionService(model_path, storage=StorageService(db_path=db_file))
    stream2 = EventStreamManager(storage=svc2.storage)
    assert svc2.baseline_service.is_user_frozen("trader-aarav") is True
    assert stream2.get_stats()["totalEvents"] == 2
    inc = svc2.storage.get_incident(ev2["incidentId"])
    assert inc is not None
    assert inc["eventCount"] == 2
    assert len(inc["timeline"]) == 2
    assert inc["containment"]["mode"] == "aws-sandbox-dry-run"


def test_step_up_otp_grant_allows_subsequent_read(detection_service):
    # First sensitive KYC access from known IP triggers STEP_UP_OTP
    res1 = detection_service.analyze(
        {
            "timestamp": "2026-12-06T11:30:00",
            "user_id": "trader-aarav",
            "user_role": "retail_trader",
            "resource_id": "angelone-vault/kyc-docs/pan-aadhaar-bundle.json",
            "resource_type": "S3",
            "action": "GetObject",
            "source_ip": "103.21.58.12",
            "bytes_transferred": 200000,
            "objects_accessed": 1,
            "sensitive_resource": True,
            "success": True,
            "source": "angelone-realtime",
        }
    )
    assert res1["policyAction"] == "STEP_UP_OTP"

    # After OTP verification grant, repeat read is allowed
    detection_service.baseline_service.grant_step_up("trader-aarav", "103.21.58.12", ttl_minutes=15)
    res2 = detection_service.analyze(
        {
            "timestamp": "2026-12-06T11:31:00",
            "user_id": "trader-aarav",
            "user_role": "retail_trader",
            "resource_id": "angelone-vault/kyc-docs/pan-aadhaar-bundle.json",
            "resource_type": "S3",
            "action": "GetObject",
            "source_ip": "103.21.58.12",
            "bytes_transferred": 200000,
            "objects_accessed": 1,
            "sensitive_resource": True,
            "success": True,
            "source": "angelone-realtime",
        }
    )
    assert res2["policyAction"] == "ALLOW"


def test_repeated_stock_buys_and_unfreeze_recovery(detection_service):
    # Clicking Buy 1 five times in a row must remain ALLOW
    for i in range(5):
        res = detection_service.analyze(
            {
                "timestamp": f"2026-12-06T11:30:0{i}",
                "user_id": "trader-aarav",
                "user_role": "retail_trader",
                "resource_id": "angelone-vault/orders/RELIANCE",
                "resource_type": "BrokerageAPI",
                "action": "PlaceOrder_BUY",
                "source_ip": "103.21.58.12",
                "bytes_transferred": 2400,
                "objects_accessed": 1,
                "sensitive_resource": False,
                "success": True,
                "source": "angelone-realtime",
            }
        )
        assert res["policyAction"] == "ALLOW"
        assert res["frozen"] is False

    # Freeze via attack, unfreeze, then immediately buy again -> must stay ALLOW
    atk = detection_service.analyze(
        {
            "timestamp": "2026-12-06T02:30:00",
            "user_id": "trader-aarav",
            "user_role": "retail_trader",
            "resource_id": "angelone-vault/kyc-docs/pan-aadhaar-bundle.json",
            "resource_type": "S3",
            "action": "GetObject",
            "source_ip": "185.220.101.45",
            "bytes_transferred": 6000000000,
            "objects_accessed": 1800,
            "sensitive_resource": True,
            "success": True,
            "source": "angelone-realtime",
        }
    )
    assert atk["frozen"] is True

    detection_service.baseline_service.unfreeze_user("trader-aarav")
    after_unfreeze = detection_service.analyze(
        {
            "timestamp": "2026-12-06T11:35:00",
            "user_id": "trader-aarav",
            "user_role": "retail_trader",
            "resource_id": "angelone-vault/orders/TCS",
            "resource_type": "BrokerageAPI",
            "action": "PlaceOrder_BUY",
            "source_ip": "103.21.58.12",
            "bytes_transferred": 2400,
            "objects_accessed": 1,
            "sensitive_resource": False,
            "success": True,
            "source": "angelone-realtime",
        }
    )
    assert after_unfreeze["policyAction"] == "ALLOW"
    assert after_unfreeze["frozen"] is False
