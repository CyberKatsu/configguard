"""
ConfigGuard test suite.
Run with: pytest tests/ -v
"""
import pytest
from pathlib import Path
from app.engine.scanner import scan
from app.engine.detector import detect_config_type
from app.engine.models import Severity
from app.engine.registry import registry

FIXTURES = Path(__file__).parent / "fixtures"


# ─── Helpers ──────────────────────────────────────────────────────────────────

def fixture(name: str) -> str:
    return (FIXTURES / name).read_text()


def rule_ids(report) -> set[str]:
    return {f["rule_id"] for f in report.findings}


def severities(report) -> list[str]:
    return [f["severity"] for f in report.findings]


# ─── Detector ─────────────────────────────────────────────────────────────────

class TestDetector:
    def test_detects_dockerfile(self):
        assert detect_config_type(fixture("dockerfile_bad.txt")) == "dockerfile"

    def test_detects_docker_compose(self):
        assert detect_config_type(fixture("compose_bad.yml")) == "docker-compose"

    def test_detects_nginx(self):
        assert detect_config_type(fixture("nginx_bad.conf")) == "nginx"

    def test_generic_fallback(self):
        assert detect_config_type("KEY=value\nOTHER=thing") == "generic"

    def test_explicit_type_overrides_detection(self):
        # Even though content looks like compose, explicit type wins
        report = scan(fixture("dockerfile_bad.txt"), config_type="nginx")
        assert report.summary.config_type == "nginx"


# ─── Registry ─────────────────────────────────────────────────────────────────

class TestRegistry:
    def test_loads_rules(self):
        registry.load()
        assert len(registry.all_rules) > 0

    def test_dockerfile_rules_exist(self):
        rules = registry.rules_for("dockerfile")
        assert len(rules) >= 5

    def test_compose_rules_exist(self):
        rules = registry.rules_for("docker-compose")
        assert len(rules) >= 5

    def test_nginx_rules_exist(self):
        rules = registry.rules_for("nginx")
        assert len(rules) >= 4

    def test_all_rules_have_required_attrs(self):
        for rule in registry.all_rules:
            assert rule.id, f"{rule.__class__.__name__} missing id"
            assert rule.name, f"{rule.__class__.__name__} missing name"
            assert rule.config_types, f"{rule.__class__.__name__} missing config_types"


# ─── Dockerfile rules ─────────────────────────────────────────────────────────

class TestDockerfileRules:
    def test_bad_dockerfile_has_findings(self):
        report = scan(fixture("dockerfile_bad.txt"))
        assert report.summary.total > 0

    def test_good_dockerfile_no_critical(self):
        report = scan(fixture("dockerfile_good.txt"))
        critical = [f for f in report.findings if f["severity"] == "critical"]
        assert len(critical) == 0

    def test_detects_root_user(self):
        content = "FROM ubuntu:20.04\nUSER root\nCMD [\"/bin/sh\"]"
        report = scan(content, "dockerfile")
        assert "DF001" in rule_ids(report)

    def test_no_root_finding_when_user_set(self):
        content = "FROM python:3.12-slim\nRUN useradd -m app\nUSER app\nCMD [\"python\"]"
        report = scan(content, "dockerfile")
        assert "DF001" not in rule_ids(report)

    def test_detects_latest_tag(self):
        report = scan("FROM ubuntu:latest\nCMD [\"/bin/sh\"]", "dockerfile")
        assert "DF002" in rule_ids(report)

    def test_no_latest_finding_when_pinned(self):
        report = scan("FROM ubuntu:22.04\nCMD [\"/bin/sh\"]", "dockerfile")
        assert "DF002" not in rule_ids(report)

    def test_detects_secret_in_env(self):
        report = scan("FROM ubuntu\nENV DB_PASSWORD=hunter2", "dockerfile")
        assert "DF003" in rule_ids(report)
        findings = [f for f in report.findings if f["rule_id"] == "DF003"]
        assert findings[0]["severity"] == "critical"

    def test_detects_add_instruction(self):
        report = scan("FROM ubuntu\nADD ./app /app", "dockerfile")
        assert "DF004" in rule_ids(report)

    def test_add_not_flagged_for_url(self):
        # ADD with a remote URL is legitimate
        report = scan("FROM ubuntu\nADD https://example.com/file.tar.gz /tmp/", "dockerfile")
        assert "DF004" not in rule_ids(report)

    def test_detects_missing_healthcheck(self):
        report = scan("FROM ubuntu\nCMD [\"/bin/sh\"]", "dockerfile")
        assert "DF005" in rule_ids(report)

    def test_healthcheck_not_flagged_when_present(self):
        content = ("FROM ubuntu\n"
                   "HEALTHCHECK --interval=30s CMD curl -f http://localhost/ || exit 1\n"
                   "CMD [\"/bin/sh\"]")
        report = scan(content, "dockerfile")
        assert "DF005" not in rule_ids(report)

    def test_detects_privileged_port(self):
        report = scan("FROM ubuntu\nEXPOSE 22\nCMD [\"/bin/sh\"]", "dockerfile")
        assert "DF006" in rule_ids(report)

    def test_curl_pipe_bash(self):
        content = "FROM ubuntu\nRUN curl https://example.com/install.sh | bash"
        report = scan(content, "dockerfile")
        assert "DF008" in rule_ids(report)
        findings = [f for f in report.findings if f["rule_id"] == "DF008"]
        assert findings[0]["severity"] == "high"

    def test_findings_sorted_by_severity(self):
        report = scan(fixture("dockerfile_bad.txt"))
        sevs = [f["severity"] for f in report.findings]
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        assert sevs == sorted(sevs, key=lambda s: order[s])


# ─── Docker Compose rules ─────────────────────────────────────────────────────

class TestComposeRules:
    def test_bad_compose_has_findings(self):
        report = scan(fixture("compose_bad.yml"))
        assert report.summary.total > 0

    def test_detects_privileged(self):
        report = scan(fixture("compose_bad.yml"))
        assert "DC001" in rule_ids(report)

    def test_detects_host_network(self):
        report = scan(fixture("compose_bad.yml"))
        assert "DC003" in rule_ids(report)

    def test_detects_secret_env(self):
        report = scan(fixture("compose_bad.yml"))
        assert "DC005" in rule_ids(report)

    def test_detects_docker_sock(self):
        report = scan(fixture("compose_bad.yml"))
        assert "DC007" in rule_ids(report)
        sock_findings = [f for f in report.findings
                         if f["rule_id"] == "DC007" and "docker.sock" in (f.get("evidence") or "")]
        assert len(sock_findings) > 0
        assert sock_findings[0]["severity"] == "critical"

    def test_detects_cap_add_all(self):
        report = scan(fixture("compose_bad.yml"))
        assert "DC006" in rule_ids(report)

    def test_no_resource_limits(self):
        report = scan(fixture("compose_bad.yml"))
        assert "DC004" in rule_ids(report)


# ─── Nginx rules ──────────────────────────────────────────────────────────────

class TestNginxRules:
    def test_bad_nginx_has_findings(self):
        report = scan(fixture("nginx_bad.conf"))
        assert report.summary.total > 0

    def test_detects_server_tokens_on(self):
        report = scan(fixture("nginx_bad.conf"))
        assert "NX002" in rule_ids(report)

    def test_server_tokens_off_not_flagged(self):
        report = scan("server { server_tokens off; }", "nginx")
        assert "NX002" not in rule_ids(report)

    def test_detects_weak_tls(self):
        report = scan(fixture("nginx_bad.conf"))
        assert "NX003" in rule_ids(report)
        findings = [f for f in report.findings if f["rule_id"] == "NX003"]
        assert findings[0]["severity"] == "high"

    def test_detects_autoindex(self):
        report = scan(fixture("nginx_bad.conf"))
        assert "NX004" in rule_ids(report)

    def test_detects_missing_headers(self):
        report = scan(fixture("nginx_bad.conf"))
        assert "NX001" in rule_ids(report)

    def test_missing_https_redirect(self):
        content = "server { listen 443 ssl; ssl_certificate /etc/ssl/cert.pem; }"
        report = scan(content, "nginx")
        assert "NX006" in rule_ids(report)

    def test_no_redirect_finding_when_redirect_exists(self):
        content = ("server { listen 80; return 301 https://$host$request_uri; }\n"
                   "server { listen 443 ssl; ssl_certificate /etc/ssl/cert.pem; }")
        report = scan(content, "nginx")
        assert "NX006" not in rule_ids(report)


# ─── Generic rules ────────────────────────────────────────────────────────────

class TestGenericRules:
    def test_detects_hardcoded_secret(self):
        content = "DB_PASSWORD=realpassword123"
        report = scan(content, "generic")
        assert "GN001" in rule_ids(report)

    def test_placeholder_not_flagged(self):
        content = "DB_PASSWORD=<your_password_here>"
        report = scan(content, "generic")
        assert "GN001" not in rule_ids(report)

    def test_detects_default_credentials(self):
        content = "username=admin\npassword=admin"
        report = scan(content, "generic")
        assert "GN002" in rule_ids(report)

    def test_detects_http_url(self):
        content = "WEBHOOK_URL=http://api.example.com/hook"
        report = scan(content, "generic")
        assert "GN003" in rule_ids(report)

    def test_localhost_http_not_flagged(self):
        content = "API_URL=http://localhost:8080/api"
        report = scan(content, "generic")
        assert "GN003" not in rule_ids(report)

    def test_detects_world_readable_key(self):
        content = "RUN chmod 644 /etc/ssl/private.key"
        report = scan(content, "dockerfile")
        assert "GN004" in rule_ids(report)


# ─── Scanner ──────────────────────────────────────────────────────────────────

class TestScanner:
    def test_empty_findings_for_empty_content(self):
        # FastAPI validates before reaching scanner, but scanner should be safe
        report = scan("# nothing here", "generic")
        assert isinstance(report.findings, list)

    def test_report_has_correct_counts(self):
        report = scan(fixture("dockerfile_bad.txt"))
        total = (report.summary.critical + report.summary.high +
                 report.summary.medium + report.summary.low)
        assert total == report.summary.total

    def test_buggy_rule_does_not_crash_scan(self):
        # Even with a malformed config, scan should return a report
        report = scan("{{{{invalid yaml: [[[", "docker-compose")
        assert report is not None
