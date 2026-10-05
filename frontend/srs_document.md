# Software Requirements Specification (SRS)
**Project Title:** Cloud Activity Anomaly Detection System

---
**General Instructions Note for the User:**
*Please note that this document is provided in Markdown format. To match your formatting requirements exactly (Times New Roman 12, Justified alignment, 1.15 line gap, etc.), it is recommended to copy and paste this text into Microsoft Word and apply the specific styles mentioned in your prompt.*

---

## Revision History

| Date | Change | Reason for Changes | Mentor Signature |
| :--- | :--- | :--- | :--- |
| [Current Date] | Initial Draft | First version of SRS | |

---

## Table of Content
1. Introduction
2. Project Description
3. System Requirements
4. Non-functional Requirements
5. Other Requirements
Appendix A: Glossary
Appendix B: Analysis Model
Appendix C: Issues List

---

# 1 INTRODUCTION

## 1.1 Purpose of the Project
The purpose of this project is to develop an enterprise-grade AI-Driven Cloud Data Leak Detection System. The scope encompasses the identification of behavioral anomalies in cloud activity (such as AWS CloudTrail logs) using an Isolation Forest machine learning model coupled with deterministic rule-based signals. The motivation for executing this project is to protect organizational cloud environments against unauthorized access, data exfiltration, and malicious insider threats by providing real-time, explainable anomaly alerts.

## 1.2 Target Beneficiary
The prime beneficiaries of the project include:
*   **Enterprise Security Teams:** Security Operations Center (SOC) analysts and Cloud Security Engineers who monitor infrastructure.
*   **System Administrators:** Professionals responsible for the upkeep and integrity of cloud architectures.
*   **Organizations:** Any business relying heavily on AWS or similar cloud infrastructure that requires robust data protection and auditing.

## 1.3 Project Scope
The software is applied in the domain of Cloud Security and Event Monitoring.
*   **Benefits:** Proactive identification of anomalous behavior, reduced response time for security incidents, and clear, explainable AI alerts.
*   **Objectives:** Deploy an unsupervised machine learning model to analyze activity logs in real-time, seamlessly integrate with AWS CloudTrail, and serve inference through a highly available API.
*   **Deliverables:** A FastAPI backend inference server, a trained Isolation Forest model, Terraform Infrastructure-as-Code (IaC) scripts for AWS deployment, and a frontend user interface for visualization.

## 1.4 References
*   Scikit-Learn Documentation (Machine Learning models)
*   FastAPI Framework Documentation
*   AWS CloudTrail and S3 Official Documentation
*   Terraform (HashiCorp) Documentation

# 2 PROJECT DESCRIPTION

## 2.1 Reference Algorithm
The primary reference algorithm for this project is the **Isolation Forest**, an unsupervised anomaly detection algorithm based on decision trees. It isolates anomalies instead of profiling normal data points. 
**Required Data Structures:** 
*   **DataFrames (Pandas):** Used during the preprocessing and training phases for efficient manipulation of structured log data.
*   **JSON Objects/Dictionaries:** Used for ingesting incoming API requests and structuring the anomaly detection responses.

## 2.2 Characteristic of Data
*   **Dataset Characteristics:** Cloud activity logs comprising features such as `timestamp`, `user_id`, `user_role`, `resource_id`, `resource_type`, `action`, `source_ip`, `bytes_transferred`, `objects_accessed`, `sensitive_resource`, and `success`.
*   **Primary Source:** Real-time logging data captured via AWS CloudTrail and routed to Amazon S3.
*   **Secondary Source:** Synthetic data generator scripts used to establish a baseline model during the initial development and testing phases.
*   **Statistical Methods:** Feature scaling and standardization for continuous numerical features (e.g., `bytes_transferred`), and categorical encoding (One-Hot Encoding) for qualitative variables (e.g., `action`, `user_role`).

## 2.3 SWOT Analysis
*   **Strengths:** Real-time API execution, unsupervised learning approach (does not require pre-labeled anomalous data), and hybrid rule-based explainability that provides context to the AI's decisions.
*   **Weaknesses:** Unsupervised models may generate false positives during the initial tuning phase until the organizational baseline is accurately captured.
*   **Opportunities:** Potential for seamless integration with other cloud service providers (Azure, GCP) and the capability to upgrade to complex deep-learning temporal models (e.g., LSTMs).
*   **Threats:** Adversarial machine learning attacks, rapid changes to cloud provider API structures, and evolving evasion techniques by malicious actors.

## 2.4 Project Features
The major features of the product include:
1.  **Log Ingestion Pipeline:** Capturing and formatting cloud activity logs.
2.  **Inference API:** A REST endpoint evaluating activities in real-time.
3.  **Explainable Alerting:** Combining ML scores with rule-based heuristics.
4.  **Infrastructure as Code:** Automated AWS deployment using Terraform.
5.  **Dashboard Visualization:** A frontend interface to view anomalies.

## 2.5 User Classes and Characteristics
*   **Security Analysts (Primary):** Highly technical users who will interact with the dashboard to investigate alerts, view anomalous scores, and mitigate threats.
*   **Cloud Administrators (Secondary):** Technical users responsible for deploying the Terraform scripts and managing the Python backend server.

## 2.6 Design and Implementation Constraints
*   **Hardware/Memory Requirements:** The server must possess sufficient RAM to hold the Scikit-Learn Isolation Forest model in memory to ensure low-latency API responses.
*   **Interfaces to Other Applications:** Seamless integration with AWS Boto3 APIs and S3 endpoints.
*   **Technologies & Tools:** Python 3.9+, FastAPI, Scikit-Learn, Terraform, HTML/JS/CSS.
*   **Language Requirements:** Python for backend logic; HashiCorp Configuration Language (HCL) for infrastructure.

## 2.7 Design diagrams

### Use-Case Diagram
```mermaid
usecaseDiagram
    actor Security_Analyst as "Security Analyst"
    actor AWS_CloudTrail as "AWS CloudTrail"
    
    package "Anomaly Detection System" {
        usecase UC1 as "Ingest Log Data"
        usecase UC2 as "Analyze Activity"
        usecase UC3 as "View Alerts"
        usecase UC4 as "Train Model"
    }
    
    AWS_CloudTrail --> UC1
    UC1 --> UC2
    Security_Analyst --> UC3
    Security_Analyst --> UC4
```

### Class Diagram
```mermaid
classDiagram
    class AnomalyDetector {
        +model: IsolationForest
        +train(data)
        +predict(event) float
    }
    class APIController {
        +analyze_activity(request) json
        +health_check() json
    }
    class CloudLogEvent {
        +timestamp: datetime
        +user_id: string
        +action: string
        +bytes_transferred: int
    }
    APIController --> AnomalyDetector : uses
    APIController --> CloudLogEvent : receives
```

### Activity Diagram
```mermaid
activityDiagram
    start
    :Receive Log Event via API;
    :Pre-process Event Data;
    if (Rule-based Flag?) then (yes)
        :Mark as Anomalous (Heuristic);
    else (no)
        :Pass to Isolation Forest;
        :Calculate Anomaly Score;
        if (Score > Threshold?) then (yes)
            :Mark as Anomalous (ML);
        else (no)
            :Mark as Normal;
        endif
    endif
    :Return JSON Response;
    stop
```

### Sequence Diagram
```mermaid
sequenceDiagram
    actor Client
    participant API as FastAPI Server
    participant ML as ML Service (Isolation Forest)
    
    Client->>API: POST /api/v1/anomaly/analyze (JSON)
    API->>ML: Transform & Send Features
    ML-->>API: Return Anomaly Score & Explainability
    API-->>Client: 200 OK (Result JSON)
```

### Data Flow Diagram (Level 0)
```mermaid
flowchart LR
    A[AWS CloudTrail] -->|Raw Logs| B(Anomaly Detection System)
    B -->|Alerts & Scores| C[Security Analyst / Dashboard]
```

### State Diagram
```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Processing : Receive API Request
    Processing --> AnalyzingML : Data Cleaned
    AnalyzingML --> GeneratingResponse : Score Calculated
    GeneratingResponse --> Idle : Send HTTP 200
```

### Collaboration Diagram
```mermaid
flowchart TD
    Client((Client App)) <-->|HTTP JSON| FastAPI[FastAPI Controller]
    FastAPI <-->|Python Objects| MLModel[Scikit-Learn Model]
    AWS[(AWS S3 / CloudTrail)] -->|Log Pull| FastAPI
```

### Deployment Diagram
```mermaid
flowchart TD
    node1[AWS Cloud] -->|Logs| node2
    subgraph node2[Server Environment]
        API[Uvicorn / FastAPI Service]
        Model[Isolation Forest Joblib]
        API --- Model
    end
    node2 -->|HTTP Response| node3[Client Web Browser]
```

## 2.8 Assumption and Dependencies
*   **Assumptions:** Organization baseline cloud activity is predictable enough to establish a standard normal distribution; users will correctly configure AWS IAM credentials for Terraform.
*   **Dependencies:** Python environment dependencies (Scikit-learn, FastAPI, Uvicorn, Pandas), HashiCorp Terraform binary, and an active AWS Account.

# 3 SYSTEM REQUIREMENTS

## 3.1 User Interface
The system will provide a web-based dashboard frontend. The interface will display a feed of analyzed cloud events, clearly highlighting events with high anomaly scores in red. 

## 3.2 Software Interface
*   **Connections:** The backend communicates with the ML model via Python memory bindings.
*   **Nature of Communications:** External clients communicate with the backend using synchronous HTTP REST protocols.
*   **API Protocols:** The application programming interface uses JSON over HTTP methods (GET for health, POST for inference).

## 3.3 Database Interface
The primary datastore for raw logs is Amazon S3 (configured via Terraform). If historical alerts are persisted on the backend, a lightweight relational database like SQLite (or PostgreSQL for enterprise scaling) will be utilized.

## 3.4 Protocols
*   **Transport:** HTTP/HTTPS.
*   **Security:** TLS encryption for all data in transit. 
*   **Data Transfer:** JSON payload transfers optimized for minimal overhead.

# 4 NON-FUNCTIONAL REQUIREMENTS

## 4.1 Performance requirements
*   **Response Time:** The inference API should process and return a score for a single event in under 200 milliseconds.
*   **Throughput:** The system should comfortably handle concurrent connections, scaling to evaluate at least 1,000 events per second in a production environment.

## 4.2 Security requirements
*   **Data Protection:** CloudTrail logs residing in S3 must be encrypted at rest (AES-256).
*   **Validation:** All incoming API requests must be validated using Pydantic schemas to prevent injection attacks.
*   **Authentication:** The REST API endpoints must eventually be protected by API Key authentication or OAuth2/JWT tokens to prevent unauthorized submissions.

## 4.3 Software Quality Attributes
*   **Availability:** High availability architecture using stateless FastAPI containers.
*   **Maintainability:** Modular architecture separating the machine learning codebase (`ml-service`) from infrastructure (`terraform`) and `frontend`.
*   **Reliability:** Deterministic rule sets act as a reliable fallback if the statistical model encounters unseen edge cases.
*   **Usability:** REST API standard conventions make it highly usable for developers.

# 5 Other Requirements
*   **CI/CD:** Future requirements include setting up automated pipelines (e.g., GitHub Actions) to automatically retrain the model when data drift is detected over a 30-day period.

---

# Appendix A: Glossary
*   **AWS:** Amazon Web Services
*   **API:** Application Programming Interface
*   **HCL:** HashiCorp Configuration Language
*   **IaC:** Infrastructure as Code
*   **JSON:** JavaScript Object Notation
*   **ML:** Machine Learning
*   **SOC:** Security Operations Center
*   **SWOT:** Strengths, Weaknesses, Opportunities, and Threats

# Appendix B: Analysis Model
The system utilizes a hybrid analysis model:
1.  **Unsupervised Machine Learning:** Isolation Forest algorithm which builds an ensemble of isolation trees for a given dataset, mapping anomalies as points with shorter path lengths.
2.  **Rule-based Heuristics:** Hardcoded thresholds (e.g., flagging impossible data transfers or root account misuse) that provide immediate, explainable deterministic triggers alongside the ML probability.

# Appendix C: Issues List
1.  Determining the optimal `contamination` parameter for the Isolation Forest based on real-world noise.
2.  Managing memory consumption during batch processing of excessively large historical CloudTrail log sets.
3.  Determining the optimal schedule for model retraining to handle concept drift in cloud usage patterns.
