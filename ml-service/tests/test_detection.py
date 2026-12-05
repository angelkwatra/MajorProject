import pytest
from app.services.detection_service import DetectionService
import os
import subprocess
import sys

@pytest.fixture(scope="session", autouse=True)
def setup_model():
    # Make sure we have a trained model before testing
    train_script = os.path.join(os.path.dirname(__file__), '../train.py')
    subprocess.run([sys.executable, train_script], check=True)

@pytest.fixture
def detection_service():
    model_path = os.path.join(os.path.dirname(__file__), '../models/isolation_forest.joblib')
    return DetectionService(model_path)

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

    stream = EventStreamManager()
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
    assert detection_service.baseline_service.is_user_frozen("ops-vikram") is True

    detection_service.baseline_service.record_feedback(res, "false_positive")
    assert detection_service.baseline_service.is_user_frozen("ops-vikram") is False
    assert "198.51.100.42" in detection_service.baseline_service.get_user_baseline("ops-vikram")["known_ips"]
    assert stream.get_stats()["totalAnomalies"] == 1
