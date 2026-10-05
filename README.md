# Cloud Activity Anomaly Detection System

This project is the initial component of an enterprise-style AI-Driven Cloud Data Leak Detection system. It identifies behavioral anomalies in cloud activity using an **Isolation Forest** model, coupled with deterministic rule-based signals for explainability.

## Architecture

* **FastAPI**: Serves the inference API.
* **Scikit-Learn**: Trains and infers the Isolation Forest machine learning model.
* **Terraform**: Infrastructure-as-code to deploy AWS CloudTrail logging to an S3 bucket (for future real-world integration).

## AWS Infrastructure Setup

If you want to deploy the AWS resources to start capturing real CloudTrail logs:
1. `cd terraform`
2. `terraform init`
3. `terraform apply`

*(Note: Data Events are enabled for S3 objects, which may incur AWS costs).*

## ML Service Setup

1. Create a virtual environment:
   ```bash
   cd ml-service
   python3 -m venv venv
   source venv/bin/activate
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

### 1. Train the Baseline Model
Generate synthetic data and train the initial Isolation Forest model:
```bash
python train.py
```
This will create `models/isolation_forest.joblib`.

### 2. Run the API Server
Start the Uvicorn/FastAPI server:
```bash
uvicorn app.main:app --reload
```

### 3. Test the Endpoints
**Health Check:**
```bash
curl http://127.0.0.1:8000/health
```

**Analyze Activity:**
```bash
curl -X POST "http://127.0.0.1:8000/api/v1/anomaly/analyze" -H "Content-Type: application/json" -d '{
  "timestamp": "2026-01-10T02:30:00",
  "user_id": "user-001",
  "user_role": "developer",
  "resource_id": "customer-data",
  "resource_type": "S3",
  "action": "GetObject",
  "source_ip": "203.0.113.50",
  "bytes_transferred": 8000000000,
  "objects_accessed": 2500,
  "sensitive_resource": true,
  "success": true
}'
```

### 4. Run Unit Tests
```bash
pytest tests/
```
