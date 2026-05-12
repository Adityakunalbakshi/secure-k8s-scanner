import yaml

def scan_k8s_yaml(file_content):

    issues = []

    data = yaml.safe_load(file_content)

    containers = data.get("spec", {}) \
                     .get("template", {}) \
                     .get("spec", {}) \
                     .get("containers", [])

    for container in containers:

        name = container.get("name", "unknown")

        # HIGH Severity
        if container.get("securityContext", {}).get("privileged") == True:
            issues.append({
                "severity": "HIGH",
                "issue": f"Container {name} is running as privileged"
            })

        # MEDIUM Severity
        if "resources" not in container:
            issues.append({
                "severity": "MEDIUM",
                "issue": f"Container {name} has no CPU/memory limits"
            })

        # LOW Severity
        if container.get("image", "").endswith(":latest"):
            issues.append({
                "severity": "LOW",
                "issue": f"Container {name} is using latest image tag"
            })

    return issues
from fastapi import FastAPI, UploadFile, File
from scanner import scan_k8s_yaml

import json
import os

app = FastAPI()

@app.get("/")
def home():
    return {
        "message": "Secure Kubernetes Deployment Scanner"
    }

@app.post("/scan-yaml")
async def scan_yaml(file: UploadFile = File(...)):

    content = await file.read()

    issues = scan_k8s_yaml(content)

    # Risk score calculation
    risk_score = 0

    for issue in issues:

        if issue["severity"] == "HIGH":
            risk_score += 40

        elif issue["severity"] == "MEDIUM":
            risk_score += 20

        elif issue["severity"] == "LOW":
            risk_score += 10

    report = {
        "filename": file.filename,
        "issues": issues,
        "risk_score": min(risk_score, 100)
    }

    # Create reports folder
    os.makedirs("reports", exist_ok=True)

    # Save report
    report_path = f"reports/{file.filename}.json"

    with open(report_path, "w") as f:
        json.dump(report, f, indent=4)

    return report