"""
Generic security rules — apply to any config type.
Rule IDs: GN001 – GN004
"""
from __future__ import annotations
import re
from ..rules.base import BaseRule
from ..models import Finding, Severity


class HardcodedSecrets(BaseRule):
    id = "GN001"
    name = "Hardcoded secret or credential detected"
    config_types = ["dockerfile", "docker-compose", "nginx", "generic"]

    # Pattern: key = value where key looks like a secret name
    # AND value looks like an actual secret (not a placeholder or empty)
    KEY_PATTERN = re.compile(
        r"(?:password|passwd|secret|api.?key|apikey|token|private.?key|"
        r"auth.?key|access.?key|aws.?secret|db.?pass|database.?pass|"
        r"client.?secret|encryption.?key)\s*[=:]\s*(['\"]?)(\S+)\1",
        re.IGNORECASE,
    )
    PLACEHOLDER_PATTERN = re.compile(
        r"^(your[-_]|<|{{|\$\{|%|example|changeme|replace|todo|xxx|placeholder|none|null|empty|"
        r"true|false|0|1)",
        re.IGNORECASE,
    )

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        seen_lines: set[int] = set()
        for i, line in enumerate(content.splitlines(), start=1):
            if line.strip().startswith("#"):
                continue
            for m in self.KEY_PATTERN.finditer(line):
                value = m.group(2)
                if not value or self.PLACEHOLDER_PATTERN.match(value):
                    continue
                if i not in seen_lines:
                    seen_lines.add(i)
                    # Redact the value in evidence
                    safe_evidence = line.strip()[:80].replace(value, "***REDACTED***")
                    findings.append(Finding(
                        rule_id=self.id,
                        title=self.name,
                        severity=Severity.CRITICAL,
                        description=(
                            "A credential or secret appears to be hardcoded in the configuration. "
                            "Committing secrets to source control or baking them into images is "
                            "one of the most common causes of credential leaks."
                        ),
                        remediation=(
                            "Use environment variables injected at runtime, or a secrets manager "
                            "(AWS Secrets Manager, HashiCorp Vault, Docker secrets):\n"
                            "  Never commit real credentials to source control.\n"
                            "  Use tools like git-secrets or truffleHog to scan your history."
                        ),
                        line_number=i,
                        evidence=safe_evidence,
                    ))
        return findings


class DefaultCredentials(BaseRule):
    id = "GN002"
    name = "Default credentials in use"
    config_types = ["dockerfile", "docker-compose", "nginx", "generic"]

    # Pairs of (username_pattern, password_value) — both must appear as assigned values
    DEFAULT_CREDS = [
        ("admin", "admin"),
        ("admin", "password"),
        ("admin", "1234"),
        ("root", "root"),
        ("root", "password"),
        ("root", "toor"),
        ("test", "test"),
        ("guest", "guest"),
    ]

    # Matches `key = value` or `key: value` lines
    ASSIGN_RE = re.compile(
        r"(?:user(?:name)?|login|user_?name)\s*[=:]\s*(\S+)"
        r"|(?:pass(?:word)?|passwd|pw)\s*[=:]\s*(\S+)",
        re.IGNORECASE,
    )

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        # Collect assigned username/password values from the config
        assigned_users: set[str] = set()
        assigned_passwords: set[str] = set()
        for i, line in enumerate(content.splitlines(), start=1):
            if line.strip().startswith("#"):
                continue
            for m in self.ASSIGN_RE.finditer(line):
                if m.group(1):
                    assigned_users.add(m.group(1).strip("'\"").lower())
                if m.group(2):
                    assigned_passwords.add(m.group(2).strip("'\"").lower())

        for username, password in self.DEFAULT_CREDS:
            if username in assigned_users and password in assigned_passwords:
                line_no = self._find_line(content.lower(), password)
                findings.append(Finding(
                    rule_id=self.id,
                    title=self.name,
                    severity=Severity.CRITICAL,
                    description=(
                        f"Default credentials ('{username}'/'{password}') appear to be in use. "
                        "Default credentials are the first thing attackers attempt and are "
                        "catalogued in public databases."
                    ),
                    remediation=(
                        "Replace with strong, unique credentials generated at deployment time:\n"
                        "  # Generate a strong password:\n"
                        "  openssl rand -base64 32\n"
                        "Then inject via environment variable or secrets manager."
                    ),
                    line_number=line_no,
                    evidence=f"Detected username: {username}, password: {password}",
                ))
                break
        return findings


class UnencryptedHttp(BaseRule):
    id = "GN003"
    name = "Unencrypted HTTP URL in configuration"
    config_types = ["dockerfile", "docker-compose", "nginx", "generic"]

    HTTP_URL = re.compile(r"http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)\S+", re.IGNORECASE)

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for i, line in enumerate(content.splitlines(), start=1):
            if line.strip().startswith("#"):
                continue
            for m in self.HTTP_URL.finditer(line):
                findings.append(Finding(
                    rule_id=self.id,
                    title=self.name,
                    severity=Severity.MEDIUM,
                    description=(
                        f"Unencrypted HTTP URL found: '{m.group()}'. "
                        "HTTP traffic is unencrypted and vulnerable to eavesdropping and "
                        "man-in-the-middle attacks."
                    ),
                    remediation=(
                        f"Replace with HTTPS:\n"
                        f"  {m.group().replace('http://', 'https://')}"
                    ),
                    line_number=i,
                    evidence=line.strip()[:120],
                ))
            if len(findings) >= 5:  # Cap to avoid noise
                break
        return findings


class WorldReadableSecretFile(BaseRule):
    id = "GN004"
    name = "Potentially world-readable secrets file"
    config_types = ["dockerfile", "docker-compose", "generic"]

    CHMOD_PATTERN = re.compile(r"chmod\s+([0-7]{3,4})\s+(\S*(?:key|cert|secret|password|\.pem|\.key|\.p12)\S*)", re.IGNORECASE)

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for i, line in enumerate(content.splitlines(), start=1):
            m = self.CHMOD_PATTERN.search(line)
            if m:
                mode = m.group(1)
                # Check if 'others' have read permission (last octet & 4 > 0)
                others = int(mode[-1])
                if others & 4:
                    findings.append(Finding(
                        rule_id=self.id,
                        title=self.name,
                        severity=Severity.HIGH,
                        description=(
                            f"File '{m.group(2)}' has permissions {mode} which grants world-read "
                            "access. Secret files should only be readable by the owning user/process."
                        ),
                        remediation=(
                            f"Restrict permissions to owner-only:\n"
                            f"  chmod 600 {m.group(2)}   # rw for owner, none for others\n"
                            f"  # or 400 for read-only: chmod 400 {m.group(2)}"
                        ),
                        line_number=i,
                        evidence=line.strip(),
                    ))
        return findings
