"""
DevSecOps Pipeline Security Platform — POC

Production patterns for:
- CI/CD security gate integration (SAST/DAST/container scanning)
- Kubernetes security policy engine (OPA/Gatekeeper simulation)
- IaC security scanner (Terraform tfsec / Checkov)
- Vulnerability management (Snyk/Trivy)
- Compliance framework mapping (ISO 27001, OWASP, CIS)
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set
from enum import Enum


# ---------------------------------------------------------------------------
# Severity Levels
# ---------------------------------------------------------------------------

class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ---------------------------------------------------------------------------
# CI/CD Security Gate — SAST / DAST / Container Scanning
# ---------------------------------------------------------------------------

@dataclass
class SecurityFinding:
    rule_id: str
    severity: Severity
    description: str
    file_path: str
    line: int = 0
    remediation: str = ""


class SecurityScanner:
    """Simulates a security scanning tool (Trivy, Snyk, Checkov, OWASP ZAP)."""

    TOOL_TYPE_LABELS = {
        "sast": "SAST (Static Analysis)",
        "dast": "DAST (Dynamic Analysis)",
        "container": "Container Scanning",
        "iac": "IaC Security Scanning",
        "sca": "SCA (Dependency Scanning)",
    }

    def __init__(self, tool_name: str, tool_type: str):
        if tool_type not in self.TOOL_TYPE_LABELS:
            raise ValueError(f"Unknown tool type: {tool_type}. Must be one of {list(self.TOOL_TYPE_LABELS)}")
        self.tool_name = tool_name
        self.tool_type = tool_type
        self._findings: List[SecurityFinding] = []

    def add_finding(self, finding: SecurityFinding) -> None:
        self._findings.append(finding)

    def get_findings_by_severity(self, severity: Severity) -> List[SecurityFinding]:
        return [f for f in self._findings if f.severity == severity]

    def has_blocking_findings(self, block_on: Set[Severity] = None) -> bool:
        if block_on is None:
            block_on = {Severity.CRITICAL, Severity.HIGH}
        return any(f.severity in block_on for f in self._findings)

    def clear(self) -> None:
        self._findings.clear()

    @property
    def finding_count(self) -> int:
        return len(self._findings)

    @property
    def critical_count(self) -> int:
        return len(self.get_findings_by_severity(Severity.CRITICAL))


class CICDSecurityGate:
    """
    CI/CD pipeline security gate — orchestrates multiple scanners and
    enforces blocking policy based on severity thresholds.
    """

    def __init__(self, name: str, block_on: Set[Severity] = None):
        self.name = name
        self.block_on = block_on or {Severity.CRITICAL, Severity.HIGH}
        self._scanners: Dict[str, SecurityScanner] = {}
        self._executions: List[Dict] = []

    def register_scanner(self, scanner: SecurityScanner) -> None:
        if scanner.tool_name in self._scanners:
            raise ValueError(f"Scanner '{scanner.tool_name}' already registered")
        self._scanners[scanner.tool_name] = scanner

    def run_gate(self, target: str) -> Dict:
        """Execute all registered scanners and apply blocking policy."""
        all_findings: List[SecurityFinding] = []
        scanner_results = {}
        for name, scanner in self._scanners.items():
            findings = scanner._findings
            scanner_results[name] = {
                "total": len(findings),
                "critical": scanner.critical_count,
                "blocked": scanner.has_blocking_findings(self.block_on),
            }
            all_findings.extend(findings)

        blocking_findings = [f for f in all_findings if f.severity in self.block_on]
        gate_passed = len(blocking_findings) == 0

        result = {
            "target": target,
            "gate": self.name,
            "passed": gate_passed,
            "total_findings": len(all_findings),
            "blocking_findings": len(blocking_findings),
            "scanner_results": scanner_results,
            "blocked_by": [f.rule_id for f in blocking_findings],
        }
        self._executions.append(result)
        return result

    def get_last_result(self) -> Optional[Dict]:
        return self._executions[-1] if self._executions else None

    @property
    def scanner_count(self) -> int:
        return len(self._scanners)


# ---------------------------------------------------------------------------
# Kubernetes Security Policy Engine (OPA/Gatekeeper simulation)
# ---------------------------------------------------------------------------

class PolicyAction(Enum):
    DENY = "deny"
    WARN = "warn"
    AUDIT = "audit"


@dataclass
class K8sPolicy:
    name: str
    description: str
    action: PolicyAction
    _rules: List[Dict] = field(default_factory=list)  # list of {"field": ..., "condition": ..., "value": ...}

    def add_rule(self, field: str, condition: str, value) -> None:
        """condition: 'equals', 'not_equals', 'in', 'not_in', 'gt', 'lt'"""
        valid_conditions = {"equals", "not_equals", "in", "not_in", "gt", "lt"}
        if condition not in valid_conditions:
            raise ValueError(f"Invalid condition: {condition}. Must be one of {valid_conditions}")
        self._rules.append({"field": field, "condition": condition, "value": value})

    def evaluate(self, resource: Dict) -> bool:
        """Returns True if all rules PASS (resource is compliant)."""
        for rule in self._rules:
            actual = resource.get(rule["field"])
            expected = rule["value"]
            condition = rule["condition"]
            if condition == "equals" and actual != expected:
                return False
            elif condition == "not_equals" and actual == expected:
                return False
            elif condition == "in" and actual not in expected:
                return False
            elif condition == "not_in" and actual in expected:
                return False
            elif condition == "gt" and not (actual is not None and actual > expected):
                return False
            elif condition == "lt" and not (actual is not None and actual < expected):
                return False
        return True


class KubernetesSecurityEngine:
    """
    OPA/Gatekeeper-style Kubernetes admission policy engine.
    Evaluates workload manifests against defined security policies.
    """

    def __init__(self, name: str):
        self.name = name
        self._policies: Dict[str, K8sPolicy] = {}
        self._audit_log: List[Dict] = []

    def register_policy(self, policy: K8sPolicy) -> None:
        if policy.name in self._policies:
            raise ValueError(f"Policy '{policy.name}' already registered")
        self._policies[policy.name] = policy

    def admit(self, resource_name: str, resource: Dict) -> Dict:
        """Admission review: evaluate resource against all policies."""
        violations = []
        warnings = []
        for policy_name, policy in self._policies.items():
            compliant = policy.evaluate(resource)
            if not compliant:
                entry = {"policy": policy_name, "action": policy.action.value, "description": policy.description}
                if policy.action == PolicyAction.DENY:
                    violations.append(entry)
                elif policy.action == PolicyAction.WARN:
                    warnings.append(entry)

        admitted = len(violations) == 0
        result = {
            "resource": resource_name,
            "admitted": admitted,
            "violations": violations,
            "warnings": warnings,
        }
        self._audit_log.append(result)
        return result

    def get_audit_log(self) -> List[Dict]:
        return list(self._audit_log)

    @property
    def policy_count(self) -> int:
        return len(self._policies)


# ---------------------------------------------------------------------------
# IaC Security Scanner (tfsec / Checkov simulation)
# ---------------------------------------------------------------------------

@dataclass
class IaCRule:
    rule_id: str
    description: str
    severity: Severity
    framework: str  # e.g. "CIS", "PCI_DSS", "ISO_27001", "OWASP"
    remediation: str = ""


class IaCSecurityScanner:
    """
    Terraform / CloudFormation IaC security scanner (tfsec/Checkov simulation).
    Evaluates resource configurations against security rules.
    """

    def __init__(self, name: str):
        self.name = name
        self._rules: Dict[str, IaCRule] = {}
        self._scan_results: List[Dict] = []

    def add_rule(self, rule: IaCRule) -> None:
        if rule.rule_id in self._rules:
            raise ValueError(f"Rule '{rule.rule_id}' already registered")
        self._rules[rule.rule_id] = rule

    def scan_resource(self, resource_type: str, resource_name: str, config: Dict) -> List[SecurityFinding]:
        """Scan a resource config and return findings."""
        findings = []
        for rule_id, rule in self._rules.items():
            # Simple policy evaluation: check for security anti-patterns
            finding = self._evaluate_rule(rule, resource_type, config)
            if finding:
                findings.append(finding)
                self._scan_results.append({
                    "resource": f"{resource_type}.{resource_name}",
                    "rule_id": rule_id,
                    "severity": rule.severity.value,
                })
        return findings

    def _evaluate_rule(self, rule: IaCRule, resource_type: str, config: Dict) -> Optional[SecurityFinding]:
        """Evaluate specific security rules against resource config."""
        # S3 encryption check
        if rule.rule_id == "AWS001" and resource_type == "aws_s3_bucket":
            if not config.get("server_side_encryption"):
                return SecurityFinding(rule.rule_id, rule.severity, rule.description, f"{resource_type}.tf")
        # Security group open access check
        if rule.rule_id == "AWS002" and resource_type == "aws_security_group":
            ingress = config.get("ingress", [])
            for rule_entry in ingress:
                if rule_entry.get("cidr_blocks") == ["0.0.0.0/0"] and rule_entry.get("from_port") == 22:
                    return SecurityFinding(rule.rule_id, rule.severity, rule.description, f"{resource_type}.tf", remediation=rule.remediation)
        # RDS public access check
        if rule.rule_id == "AWS003" and resource_type == "aws_db_instance":
            if config.get("publicly_accessible", False):
                return SecurityFinding(rule.rule_id, rule.severity, rule.description, f"{resource_type}.tf", remediation=rule.remediation)
        # IAM wildcard action check
        if rule.rule_id == "AWS004" and resource_type == "aws_iam_policy":
            statements = config.get("statements", [])
            for stmt in statements:
                if stmt.get("actions") == ["*"]:
                    return SecurityFinding(rule.rule_id, rule.severity, rule.description, f"{resource_type}.tf")
        return None

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    @property
    def total_findings(self) -> int:
        return len(self._scan_results)


# ---------------------------------------------------------------------------
# Compliance Framework Mapper
# ---------------------------------------------------------------------------

class ComplianceStandard(Enum):
    ISO_27001 = "ISO 27001"
    OWASP_TOP10 = "OWASP Top 10"
    CIS = "CIS Controls"
    NIST = "NIST CSF"
    PCI_DSS = "PCI DSS"


class ComplianceMapper:
    """
    Maps security controls and findings to compliance framework requirements.
    """

    def __init__(self):
        self._controls: Dict[str, Dict] = {}  # control_id -> {standard, description, implemented}
        self._findings_mapped: Dict[str, List[str]] = {}  # control_id -> [finding rule_ids]

    def register_control(self, control_id: str, standard: ComplianceStandard, description: str) -> None:
        if control_id in self._controls:
            raise ValueError(f"Control '{control_id}' already registered")
        self._controls[control_id] = {
            "standard": standard.value,
            "description": description,
            "implemented": False,
        }

    def mark_implemented(self, control_id: str) -> None:
        if control_id not in self._controls:
            raise KeyError(f"Control '{control_id}' not registered")
        self._controls[control_id]["implemented"] = True

    def map_finding_to_control(self, control_id: str, rule_id: str) -> None:
        if control_id not in self._controls:
            raise KeyError(f"Control '{control_id}' not registered")
        if control_id not in self._findings_mapped:
            self._findings_mapped[control_id] = []
        self._findings_mapped[control_id].append(rule_id)

    def compliance_score(self, standard: ComplianceStandard) -> float:
        """Return % of controls implemented for a given standard."""
        controls = [c for c in self._controls.values() if c["standard"] == standard.value]
        if not controls:
            return 0.0
        implemented = sum(1 for c in controls if c["implemented"])
        return implemented / len(controls)

    def get_unimplemented_controls(self, standard: ComplianceStandard) -> List[str]:
        return [
            cid for cid, c in self._controls.items()
            if c["standard"] == standard.value and not c["implemented"]
        ]

    @property
    def total_controls(self) -> int:
        return len(self._controls)
