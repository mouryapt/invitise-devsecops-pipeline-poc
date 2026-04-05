"""Tests for DevSecOps Pipeline Security Platform POC"""
import pytest
from devsecops_pipeline import (
    SecurityFinding, Severity, SecurityScanner, CICDSecurityGate,
    K8sPolicy, PolicyAction, KubernetesSecurityEngine,
    IaCRule, IaCSecurityScanner,
    ComplianceMapper, ComplianceStandard,
)


class TestSecurityScanner:
    def test_scanner_creation(self):
        s = SecurityScanner("trivy", "container")
        assert s.tool_name == "trivy"
        assert s.finding_count == 0

    def test_invalid_tool_type_raises(self):
        with pytest.raises(ValueError, match="Unknown tool type"):
            SecurityScanner("bad", "invalid_type")

    def test_add_finding(self):
        s = SecurityScanner("trivy", "container")
        s.add_finding(SecurityFinding("CVE-001", Severity.CRITICAL, "RCE vuln", "Dockerfile"))
        assert s.finding_count == 1
        assert s.critical_count == 1

    def test_get_findings_by_severity(self):
        s = SecurityScanner("snyk", "sca")
        s.add_finding(SecurityFinding("CVE-001", Severity.CRITICAL, "crit", "app.py"))
        s.add_finding(SecurityFinding("CVE-002", Severity.HIGH, "high", "app.py"))
        s.add_finding(SecurityFinding("CVE-003", Severity.LOW, "low", "app.py"))
        assert len(s.get_findings_by_severity(Severity.CRITICAL)) == 1
        assert len(s.get_findings_by_severity(Severity.HIGH)) == 1
        assert len(s.get_findings_by_severity(Severity.LOW)) == 1

    def test_has_blocking_findings(self):
        s = SecurityScanner("checkov", "iac")
        s.add_finding(SecurityFinding("CKV_001", Severity.CRITICAL, "IaC issue", "main.tf"))
        assert s.has_blocking_findings() is True

    def test_no_blocking_findings(self):
        s = SecurityScanner("checkov", "iac")
        s.add_finding(SecurityFinding("CKV_001", Severity.LOW, "minor", "main.tf"))
        assert s.has_blocking_findings() is False

    def test_clear_findings(self):
        s = SecurityScanner("trivy", "container")
        s.add_finding(SecurityFinding("CVE-001", Severity.HIGH, "h", "Dockerfile"))
        s.clear()
        assert s.finding_count == 0

    def test_custom_block_on(self):
        s = SecurityScanner("zap", "dast")
        s.add_finding(SecurityFinding("OWASP-001", Severity.MEDIUM, "XSS", "app.js"))
        assert s.has_blocking_findings({Severity.MEDIUM}) is True
        assert s.has_blocking_findings({Severity.CRITICAL}) is False


class TestCICDSecurityGate:
    def test_gate_creation(self):
        gate = CICDSecurityGate("build-gate")
        assert gate.scanner_count == 0

    def test_register_scanner(self):
        gate = CICDSecurityGate("gate")
        s = SecurityScanner("trivy", "container")
        gate.register_scanner(s)
        assert gate.scanner_count == 1

    def test_duplicate_scanner_raises(self):
        gate = CICDSecurityGate("gate")
        s = SecurityScanner("trivy", "container")
        gate.register_scanner(s)
        with pytest.raises(ValueError, match="already registered"):
            gate.register_scanner(SecurityScanner("trivy", "sast"))

    def test_gate_passes_no_findings(self):
        gate = CICDSecurityGate("gate")
        gate.register_scanner(SecurityScanner("trivy", "container"))
        result = gate.run_gate("my-app:v1.0")
        assert result["passed"] is True
        assert result["blocking_findings"] == 0

    def test_gate_blocks_critical(self):
        gate = CICDSecurityGate("gate")
        s = SecurityScanner("trivy", "container")
        s.add_finding(SecurityFinding("CVE-2024-001", Severity.CRITICAL, "RCE", "Dockerfile"))
        gate.register_scanner(s)
        result = gate.run_gate("my-app:v1.0")
        assert result["passed"] is False
        assert result["blocking_findings"] == 1

    def test_gate_passes_low_severity(self):
        gate = CICDSecurityGate("gate")
        s = SecurityScanner("checkov", "iac")
        s.add_finding(SecurityFinding("CKV_001", Severity.LOW, "low risk", "main.tf"))
        gate.register_scanner(s)
        result = gate.run_gate("infra")
        assert result["passed"] is True

    def test_gate_multiple_scanners(self):
        gate = CICDSecurityGate("full-gate")
        sast = SecurityScanner("semgrep", "sast")
        dast = SecurityScanner("zap", "dast")
        container = SecurityScanner("trivy", "container")
        sast.add_finding(SecurityFinding("SQL-001", Severity.HIGH, "SQLi", "db.py"))
        gate.register_scanner(sast)
        gate.register_scanner(dast)
        gate.register_scanner(container)
        result = gate.run_gate("app")
        assert result["passed"] is False
        assert result["scanner_results"]["semgrep"]["blocked"] is True
        assert result["scanner_results"]["zap"]["blocked"] is False

    def test_gate_get_last_result(self):
        gate = CICDSecurityGate("gate")
        gate.register_scanner(SecurityScanner("trivy", "container"))
        gate.run_gate("app:v1")
        last = gate.get_last_result()
        assert last is not None
        assert last["target"] == "app:v1"

    def test_gate_no_result_before_run(self):
        gate = CICDSecurityGate("gate")
        assert gate.get_last_result() is None


class TestKubernetesSecurityEngine:
    def test_engine_creation(self):
        engine = KubernetesSecurityEngine("k8s-security")
        assert engine.policy_count == 0

    def test_register_policy(self):
        engine = KubernetesSecurityEngine("engine")
        policy = K8sPolicy("no-root", "Deny root containers", PolicyAction.DENY)
        engine.register_policy(policy)
        assert engine.policy_count == 1

    def test_duplicate_policy_raises(self):
        engine = KubernetesSecurityEngine("engine")
        p = K8sPolicy("p1", "desc", PolicyAction.DENY)
        engine.register_policy(p)
        with pytest.raises(ValueError, match="already registered"):
            engine.register_policy(K8sPolicy("p1", "other", PolicyAction.WARN))

    def test_admit_compliant_pod(self):
        engine = KubernetesSecurityEngine("engine")
        p = K8sPolicy("no-root", "No root user", PolicyAction.DENY)
        p.add_rule("run_as_root", "equals", False)
        engine.register_policy(p)
        resource = {"run_as_root": False, "image": "nginx:1.25"}
        result = engine.admit("nginx-pod", resource)
        assert result["admitted"] is True
        assert len(result["violations"]) == 0

    def test_deny_root_container(self):
        engine = KubernetesSecurityEngine("engine")
        p = K8sPolicy("no-root", "No root user", PolicyAction.DENY)
        p.add_rule("run_as_root", "equals", False)
        engine.register_policy(p)
        result = engine.admit("root-pod", {"run_as_root": True})
        assert result["admitted"] is False
        assert len(result["violations"]) == 1

    def test_warn_policy_does_not_block(self):
        engine = KubernetesSecurityEngine("engine")
        p = K8sPolicy("latest-tag", "Warn on latest image tag", PolicyAction.WARN)
        p.add_rule("image_tag", "not_equals", "latest")
        engine.register_policy(p)
        result = engine.admit("app-pod", {"image_tag": "latest"})
        assert result["admitted"] is True
        assert len(result["warnings"]) == 1

    def test_invalid_policy_condition_raises(self):
        p = K8sPolicy("bad-policy", "desc", PolicyAction.DENY)
        with pytest.raises(ValueError, match="Invalid condition"):
            p.add_rule("field", "invalid_op", "value")

    def test_audit_log(self):
        engine = KubernetesSecurityEngine("engine")
        engine.admit("pod-1", {"image": "nginx"})
        engine.admit("pod-2", {"image": "redis"})
        log = engine.get_audit_log()
        assert len(log) == 2

    def test_multiple_policies_all_must_pass(self):
        engine = KubernetesSecurityEngine("engine")
        p1 = K8sPolicy("no-root", "No root", PolicyAction.DENY)
        p1.add_rule("run_as_root", "equals", False)
        p2 = K8sPolicy("read-only-fs", "Read-only filesystem", PolicyAction.DENY)
        p2.add_rule("read_only_root_fs", "equals", True)
        engine.register_policy(p1)
        engine.register_policy(p2)
        # Passes both
        result = engine.admit("good-pod", {"run_as_root": False, "read_only_root_fs": True})
        assert result["admitted"] is True
        # Fails one
        result = engine.admit("bad-pod", {"run_as_root": False, "read_only_root_fs": False})
        assert result["admitted"] is False


class TestIaCSecurityScanner:
    def _make_scanner(self):
        scanner = IaCSecurityScanner("tfsec")
        scanner.add_rule(IaCRule("AWS001", "S3 bucket encryption disabled", Severity.HIGH, "CIS", "Enable SSE-S3 or SSE-KMS"))
        scanner.add_rule(IaCRule("AWS002", "SSH port open to internet", Severity.CRITICAL, "CIS", "Restrict to known CIDRs"))
        scanner.add_rule(IaCRule("AWS003", "RDS publicly accessible", Severity.HIGH, "PCI_DSS", "Set publicly_accessible=false"))
        scanner.add_rule(IaCRule("AWS004", "IAM policy with wildcard actions", Severity.HIGH, "ISO_27001", "Use least-privilege policies"))
        return scanner

    def test_scanner_creation(self):
        s = IaCSecurityScanner("tfsec")
        assert s.rule_count == 0

    def test_add_rule(self):
        s = self._make_scanner()
        assert s.rule_count == 4

    def test_duplicate_rule_raises(self):
        s = self._make_scanner()
        with pytest.raises(ValueError, match="already registered"):
            s.add_rule(IaCRule("AWS001", "dup", Severity.LOW, "CIS"))

    def test_scan_unencrypted_s3(self):
        s = self._make_scanner()
        findings = s.scan_resource("aws_s3_bucket", "data-bucket", {"server_side_encryption": False})
        assert any(f.rule_id == "AWS001" for f in findings)

    def test_scan_encrypted_s3_passes(self):
        s = self._make_scanner()
        findings = s.scan_resource("aws_s3_bucket", "secure-bucket", {"server_side_encryption": True})
        assert not any(f.rule_id == "AWS001" for f in findings)

    def test_scan_open_ssh(self):
        s = self._make_scanner()
        config = {"ingress": [{"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]}
        findings = s.scan_resource("aws_security_group", "open-sg", config)
        assert any(f.rule_id == "AWS002" and f.severity == Severity.CRITICAL for f in findings)

    def test_scan_public_rds(self):
        s = self._make_scanner()
        findings = s.scan_resource("aws_db_instance", "public-db", {"publicly_accessible": True})
        assert any(f.rule_id == "AWS003" for f in findings)

    def test_scan_wildcard_iam(self):
        s = self._make_scanner()
        config = {"statements": [{"actions": ["*"], "resources": ["*"]}]}
        findings = s.scan_resource("aws_iam_policy", "admin-policy", config)
        assert any(f.rule_id == "AWS004" for f in findings)

    def test_total_findings_tracked(self):
        s = self._make_scanner()
        s.scan_resource("aws_s3_bucket", "b1", {"server_side_encryption": False})
        s.scan_resource("aws_db_instance", "db1", {"publicly_accessible": True})
        assert s.total_findings >= 2


class TestComplianceMapper:
    def test_mapper_creation(self):
        m = ComplianceMapper()
        assert m.total_controls == 0

    def test_register_control(self):
        m = ComplianceMapper()
        m.register_control("A.10.1.1", ComplianceStandard.ISO_27001, "Encryption at rest")
        assert m.total_controls == 1

    def test_duplicate_control_raises(self):
        m = ComplianceMapper()
        m.register_control("A.10.1.1", ComplianceStandard.ISO_27001, "desc")
        with pytest.raises(ValueError, match="already registered"):
            m.register_control("A.10.1.1", ComplianceStandard.ISO_27001, "dup")

    def test_mark_implemented(self):
        m = ComplianceMapper()
        m.register_control("1.1", ComplianceStandard.CIS, "Inventory")
        m.mark_implemented("1.1")
        assert m.compliance_score(ComplianceStandard.CIS) == 1.0

    def test_mark_unknown_control_raises(self):
        m = ComplianceMapper()
        with pytest.raises(KeyError):
            m.mark_implemented("nonexistent")

    def test_compliance_score(self):
        m = ComplianceMapper()
        m.register_control("A.10.1.1", ComplianceStandard.ISO_27001, "Encryption")
        m.register_control("A.12.3.1", ComplianceStandard.ISO_27001, "Backup")
        m.register_control("A.9.1.1", ComplianceStandard.ISO_27001, "Access control")
        m.mark_implemented("A.10.1.1")
        m.mark_implemented("A.12.3.1")
        score = m.compliance_score(ComplianceStandard.ISO_27001)
        assert abs(score - 2/3) < 0.001

    def test_empty_standard_score(self):
        m = ComplianceMapper()
        assert m.compliance_score(ComplianceStandard.PCI_DSS) == 0.0

    def test_get_unimplemented_controls(self):
        m = ComplianceMapper()
        m.register_control("1.1", ComplianceStandard.NIST, "desc1")
        m.register_control("1.2", ComplianceStandard.NIST, "desc2")
        m.mark_implemented("1.1")
        unimplemented = m.get_unimplemented_controls(ComplianceStandard.NIST)
        assert "1.2" in unimplemented
        assert "1.1" not in unimplemented

    def test_map_finding_to_control(self):
        m = ComplianceMapper()
        m.register_control("A.10.1.1", ComplianceStandard.ISO_27001, "Encryption")
        m.map_finding_to_control("A.10.1.1", "AWS001")
        assert "AWS001" in m._findings_mapped["A.10.1.1"]

    def test_map_finding_unknown_control_raises(self):
        m = ComplianceMapper()
        with pytest.raises(KeyError):
            m.map_finding_to_control("nonexistent", "AWS001")


class TestDevSecOpsIntegration:
    def test_full_pipeline_security_check(self):
        """End-to-end: CI/CD gate + K8s policies + IaC scanning + compliance mapping"""
        # 1. CI/CD Security Gate
        gate = CICDSecurityGate("prod-gate", block_on={Severity.CRITICAL, Severity.HIGH})
        container_scanner = SecurityScanner("trivy", "container")
        sast_scanner = SecurityScanner("semgrep", "sast")
        gate.register_scanner(container_scanner)
        gate.register_scanner(sast_scanner)
        # No findings — gate passes
        result = gate.run_gate("fintech-api:v1.2.0")
        assert result["passed"] is True

        # 2. Add a critical finding — gate blocks
        container_scanner.add_finding(
            SecurityFinding("CVE-2024-1234", Severity.CRITICAL, "RCE in base image", "Dockerfile")
        )
        result = gate.run_gate("fintech-api:v1.2.1")
        assert result["passed"] is False

        # 3. Kubernetes Security
        engine = KubernetesSecurityEngine("prod-k8s")
        no_root = K8sPolicy("no-privileged", "No privileged containers", PolicyAction.DENY)
        no_root.add_rule("privileged", "equals", False)
        engine.register_policy(no_root)
        good_pod = engine.admit("api-pod", {"privileged": False, "image": "fintech-api:v1.2.0"})
        assert good_pod["admitted"] is True
        bad_pod = engine.admit("priv-pod", {"privileged": True})
        assert bad_pod["admitted"] is False

        # 4. IaC Security
        iac = IaCSecurityScanner("tfsec")
        iac.add_rule(IaCRule("AWS001", "S3 unencrypted", Severity.HIGH, "CIS"))
        iac.add_rule(IaCRule("AWS002", "SSH open", Severity.CRITICAL, "CIS"))
        good_s3 = iac.scan_resource("aws_s3_bucket", "app-data", {"server_side_encryption": True})
        assert len(good_s3) == 0

        # 5. Compliance
        mapper = ComplianceMapper()
        mapper.register_control("A.12.6.1", ComplianceStandard.ISO_27001, "Vulnerability management")
        mapper.register_control("6.2", ComplianceStandard.PCI_DSS, "Vulnerability scanning")
        mapper.mark_implemented("A.12.6.1")
        mapper.map_finding_to_control("A.12.6.1", "CVE-2024-1234")
        iso_score = mapper.compliance_score(ComplianceStandard.ISO_27001)
        assert iso_score == 1.0
