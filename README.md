# invitise-devsecops-pipeline-poc

**DevSecOps Pipeline Security Platform — POC**

A production-pattern proof-of-concept demonstrating shift-left security integration for CI/CD pipelines, Kubernetes admission control, IaC scanning, and compliance framework mapping.

## What This Demonstrates

- **CI/CD Security Gate** — orchestrates SAST, DAST, container scanning, and SCA tools (Trivy, Snyk, Checkov, OWASP ZAP); enforces blocking policy based on severity thresholds
- **Kubernetes Security Policy Engine** — OPA/Gatekeeper-style admission control; evaluates workload manifests against deny/warn/audit policies
- **IaC Security Scanner** — tfsec/Checkov simulation; detects AWS misconfigurations (unencrypted S3, open SSH, publicly accessible RDS, IAM wildcard actions)
- **Compliance Framework Mapper** — maps security controls and findings to ISO 27001, OWASP Top 10, CIS Controls, NIST CSF, PCI DSS

## Architecture

```
devsecops_pipeline.py
├── Severity                  — CRITICAL / HIGH / MEDIUM / LOW / INFO
├── SecurityFinding           — finding dataclass (rule_id, severity, file_path, remediation)
├── SecurityScanner           — multi-tool scanner (SAST/DAST/container/IaC/SCA)
├── CICDSecurityGate          — pipeline gate orchestrator with blocking policy
├── K8sPolicy                 — OPA-style admission policy with rule evaluation
├── KubernetesSecurityEngine  — admission controller with audit log
├── IaCRule                   — infrastructure-as-code security rule
├── IaCSecurityScanner        — Terraform/CloudFormation scanner simulation
├── ComplianceStandard        — ISO 27001 / OWASP / CIS / NIST / PCI DSS enum
└── ComplianceMapper          — control registry with implementation tracking
```

## Tech Stack

- Python 3.8+
- No external runtime dependencies (pure stdlib + dataclasses)
- pytest for tests

## Running Tests

```bash
pip install -r requirements.txt
pytest tests/ -v
```

## Key Security Patterns

| Pattern | Implementation |
|---------|---------------|
| Shift-left blocking | `CICDSecurityGate.run_gate()` blocks on CRITICAL/HIGH by default |
| Admission control | `KubernetesSecurityEngine.admit()` evaluates DENY/WARN/AUDIT policies |
| IaC policy-as-code | `IaCSecurityScanner` checks S3 encryption, SSH open groups, RDS exposure, IAM wildcards |
| Compliance mapping | `ComplianceMapper.compliance_score()` returns % implemented per standard |
