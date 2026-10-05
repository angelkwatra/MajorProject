import pytest
from app.services.detection_service import DetectionService
import os
import subprocess

@pytest.fixture(scope="session", autouse=True)
def setup_model():
    # Make sure we have a trained model before testing
    train_script = os.path.join(os.path.dirname(__file__), '../train.py')
    subprocess.run(["python3", train_script], check=True)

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
