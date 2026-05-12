from fastapi import FastAPI, UploadFile, File
from scanner import scan_k8s_yaml
import json
import os

app = FastAPI()

@app.get("/")
def home():
    return {"message": "Secure Kubernetes Deployment Scanner"}

@app.post("/scan-yaml")
async def scan_yaml(file: UploadFile = File(...)):
    content = await file.read()

    issues = scan_k8s_yaml(content)

    risk_score = len(issues) * 20

    report = {
        "filename": file.filename,
        "issues": issues,
        "risk_score": min(risk_score, 100)
    }

    os.makedirs("../reports", exist_ok=True)

    report_path = f"../reports/{file.filename}.json"

    with open(report_path, "w") as f:
        json.dump(report, f, indent=4)

    return report
import yaml

def scan_k8s_yaml(file_content):
    issues = []

    data = yaml.safe_load(file_content)

    containers = data.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])

    for container in containers:
        name = container.get("name", "unknown")

        if container.get("securityContext", {}).get("privileged") == True:
            issues.append(f"Container {name} is running as privileged")

        if "resources" not in container:
            issues.append(f"Container {name} has no CPU/memory limits")

        if container.get("image", "").endswith(":latest"):
            issues.append(f"Container {name} is using latest image tag")

    return issues