from fastapi import APIRouter
from pydantic import BaseModel
from app.services.detection_service import DetectionService
import os

router = APIRouter()

# Path to the trained model
MODEL_PATH = os.path.join(os.path.dirname(__file__), '../../models/isolation_forest.joblib')
detection_service = DetectionService(model_path=MODEL_PATH)

class ActivityRequest(BaseModel):
    timestamp: str
    user_id: str
    user_role: str
    resource_id: str
    resource_type: str
    action: str
    source_ip: str
    bytes_transferred: int
    objects_accessed: int
    sensitive_resource: bool
    success: bool

@router.get("/health")
def health_check():
    return {"status": "ok"}

@router.post("/api/v1/anomaly/analyze")
def analyze_activity(request: ActivityRequest):
    return detection_service.analyze(request.model_dump())
