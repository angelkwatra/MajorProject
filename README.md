# Cloud Activity Anomaly Detection System

This project is the initial component of an enterprise-style AI-Driven Cloud Data Leak Detection system. It identifies behavioral anomalies in cloud activity using an **Isolation Forest** model, coupled with deterministic rule-based signals for explainability.

## Architecture

* **FastAPI**: Serves the inference API.
* **Scikit-Learn**: Trains and infers the Isolation Forest machine learning model.
* **Terraform**: Infrastructure-as-code to deploy AWS CloudTrail logging to an S3 bucket (for future real-world integration).

## AWS Infrastructure Setup (`cloud-sentinel-new` profile, `ap-south-1`)

Terraform is configured in [terraform/variables.tf](terraform/variables.tf) to default to `aws_profile = "cloud-sentinel-new"` and `aws_region = "ap-south-1"`.

1. Verify your active AWS profile:
   ```bash
   AWS_PROFILE=cloud-sentinel-new aws sts get-caller-identity
   ```
2. Deploy CloudTrail, the CloudTrail S3 bucket, the AngelOne Vault S3 bucket, and least-privilege IAM users:
   ```bash
   cd terraform
   terraform init
   terraform apply
   ```
3. Copy outputs into `ml-service/.env` and `angelone-app/.env` (see `.env.example` in each folder):
   ```bash
   terraform output cloudtrail_bucket_name
   terraform output angelone_vault_bucket_name
   terraform output ml_service_access_key
   terraform output -raw ml_service_secret_key
   ```

## Running the Real-Time End-to-End Stack

Open 3 terminals:

1. **CloudSentinel ML & SSE Streaming Backend (port 8000):**
   ```bash
   cd ml-service
   source venv/bin/activate
   uvicorn app.main:app --reload --port 8000
   ```
2. **AngelOne Pulse Target Brokerage App (port 8001):**
   ```bash
   cd angelone-app
   ../ml-service/venv/bin/uvicorn app.main:app --reload --port 8001
   ```
   *(Runs against your real `ANGELONE_VAULT_BUCKET` on AWS S3 if configured in `angelone-app/.env`, or automatically falls back to `angelone-app/local_vault/`.)*
3. **CloudSentinel AI Dashboard (Vite/React):**
   ```bash
   cd frontend
   npm run dev
   ```
   Open the dashboard and AngelOne Pulse (`http://127.0.0.1:8001`) side by side — every trade or S3 KYC download streams to CloudSentinel in real time via SSE.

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

### 4. Run Unit Tests & Ablation Benchmark
```bash
python -m pytest tests/ -v
python evaluate.py
```

## Deployment Options

### Option A: Docker Compose (Single Command)
```bash
docker compose up --build
```
- Dashboard: `http://localhost:5173`
- AngelOne Pulse: `http://localhost:8001`
- CloudSentinel ML API: `http://localhost:8000`

### Option B: Render Blueprint (`render.yaml`)
Push the repository to GitHub and deploy using [render.yaml](render.yaml) (Render automatically builds `cloudsentinel-ml`, `angelone-pulse`, and `cloudsentinel-dashboard` and injects `SENTINEL_URL`, `VITE_API_BASE`, and `VITE_ANGELONE_URL`).
