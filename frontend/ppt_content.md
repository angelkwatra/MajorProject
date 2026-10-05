# PowerPoint Presentation Content
**Topic:** Cloud Activity Anomaly Detection System

---

## Slide 1: Tools and Technologies
*   **Programming Languages:** Python 3.9+ (Backend/ML), JavaScript/HTML/CSS (Frontend), HCL (Infrastructure)
*   **Machine Learning:** Scikit-Learn (Isolation Forest algorithm), Pandas, NumPy
*   **Backend Framework:** FastAPI, Uvicorn (ASGI server)
*   **Cloud & Infrastructure:** Amazon Web Services (AWS) CloudTrail, Amazon S3
*   **Infrastructure as Code (IaC):** HashiCorp Terraform
*   **Testing:** Pytest

---

## Slide 2: Methodology
**Agile & Iterative Development Approach:**
1.  **Data Generation & Baselining:** Generate synthetic AWS CloudTrail logs to simulate normal and anomalous behavior.
2.  **Model Training:** Train an unsupervised Isolation Forest model on the baseline data to establish anomaly thresholds.
3.  **API Development:** Wrap the trained model in a high-performance REST API using FastAPI.
4.  **Heuristics Integration:** Add deterministic rule-based checks to provide explainability alongside the ML probability scores.
5.  **Infrastructure Deployment:** Use Terraform to securely route real-world AWS CloudTrail logs to an S3 bucket for inference.
6.  **Frontend Visualization:** Develop a dashboard to visualize alerts and anomalies for security analysts.

---

## Slide 3: PERT Chart (Project Evaluation and Review Technique)
*Note: You can use the text-based workflow below to generate a PERT chart in your presentation software, or use the generated diagram below.*

**Tasks & Dependencies:**
*   **A.** Requirements Gathering (Duration: 1 wk)
*   **B.** Data Generation & Preprocessing (Duration: 2 wks) -> *Depends on A*
*   **C.** Isolation Forest Model Training (Duration: 2 wks) -> *Depends on B*
*   **D.** API Backend Development (Duration: 2 wks) -> *Depends on B*
*   **E.** Heuristics & Explainability Logic (Duration: 1 wk) -> *Depends on C, D*
*   **F.** Terraform AWS Infrastructure (Duration: 1 wk) -> *Depends on A*
*   **G.** Frontend Dashboard (Duration: 2 wks) -> *Depends on D*
*   **H.** Integration & Testing (Duration: 1 wk) -> *Depends on E, F, G*

**PERT Diagram:**
```mermaid
flowchart LR
    A((A: Req.<br/>1w)) --> B((B: Data<br/>2w))
    A --> F((F: Infra<br/>1w))
    
    B --> C((C: Model<br/>2w))
    B --> D((D: API<br/>2w))
    
    C --> E((E: Rules<br/>1w))
    D --> E
    
    D --> G((G: UI<br/>2w))
    
    E --> H((H: Test<br/>1w))
    F --> H
    G --> H
```

---

## Slide 4: References
*   **Scikit-Learn Developers.** (n.d.). *Isolation Forest Documentation.* Retrieved from scikit-learn.org
*   **FastAPI / Tiangolo.** (n.d.). *FastAPI Documentation.* Retrieved from fastapi.tiangolo.com
*   **Amazon Web Services.** (n.d.). *AWS CloudTrail Documentation.* Retrieved from docs.aws.amazon.com/cloudtrail
*   **HashiCorp.** (n.d.). *Terraform AWS Provider.* Retrieved from registry.terraform.io
