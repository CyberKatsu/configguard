"""
Dockerfile security rules.
Rule IDs: DF001 – DF009
"""
from __future__ import annotations
import re
from ..rules.base import BaseRule
from ..models import Finding, Severity


class RunningAsRoot(BaseRule):
    id = "DF001"
    name = "Container running as root"
    config_types = ["dockerfile"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        lines = content.splitlines()
        has_user = any(
            re.match(r"^\s*USER\s+(?!root\b|0\b)", line, re.IGNORECASE)
            for line in lines
        )
        user_root = any(
            re.match(r"^\s*USER\s+(root|0)\b", line, re.IGNORECASE)
            for line in lines
        )
        if has_user and not user_root:
            return []
        finding = Finding(
            rule_id=self.id,
            title=self.name,
            severity=Severity.CRITICAL if user_root else Severity.HIGH,
            description=(
                "The container runs as root (UID 0). A process breakout gives an attacker "
                "full root access to the host if the container runtime is misconfigured."
            ),
            remediation=(
                "Create a dedicated non-root user and switch to it before the final CMD/ENTRYPOINT:\n"
                "  RUN groupadd -r appuser && useradd -r -g appuser appuser\n"
                "  USER appuser"
            ),
        )
        if user_root:
            line_no = self._find_line(content, "USER root") or self._find_line(content, "USER 0")
            finding.line_number = line_no
            finding.evidence = "USER root"
        return [finding]


class LatestTag(BaseRule):
    id = "DF002"
    name = "Unpinned base image tag (:latest or no tag)"
    config_types = ["dockerfile"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for i, line in enumerate(content.splitlines(), start=1):
            m = re.match(r"^\s*FROM\s+([^\s]+)", line, re.IGNORECASE)
            if not m:
                continue
            image = m.group(1)
            # Skip scratch and aliases
            if image.lower() in ("scratch", "as"):
                continue
            if ":latest" in image or (":" not in image and "@" not in image):
                findings.append(Finding(
                    rule_id=self.id,
                    title=self.name,
                    severity=Severity.MEDIUM,
                    description=(
                        f"Base image '{image}' uses an unpinned tag. This can cause "
                        "unexpected behaviour when the tag is updated and breaks reproducible builds."
                    ),
                    remediation=(
                        f"Pin to a specific digest or version tag:\n"
                        f"  FROM {image.split(':')[0]}:1.24.0\n"
                        f"  # or use a digest: FROM {image.split(':')[0]}@sha256:<hash>"
                    ),
                    line_number=i,
                    evidence=line.strip(),
                ))
        return findings


class SecretsInEnv(BaseRule):
    id = "DF003"
    name = "Potential secret in ENV or ARG instruction"
    config_types = ["dockerfile"]

    SECRET_PATTERNS = re.compile(
        r"(password|passwd|secret|api_key|apikey|token|private_key|auth_key|"
        r"db_pass|database_password|access_key|aws_secret)",
        re.IGNORECASE,
    )

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for i, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not re.match(r"^\s*(ENV|ARG)\s+", stripped, re.IGNORECASE):
                continue
            if self.SECRET_PATTERNS.search(stripped):
                findings.append(Finding(
                    rule_id=self.id,
                    title=self.name,
                    severity=Severity.CRITICAL,
                    description=(
                        "Hardcoding secrets in ENV or ARG instructions bakes them into every "
                        "image layer and makes them visible via 'docker inspect' and image history."
                    ),
                    remediation=(
                        "Pass secrets at runtime using Docker secrets or environment injection:\n"
                        "  # Runtime injection (never in the Dockerfile):\n"
                        "  docker run -e DB_PASSWORD=$DB_PASSWORD myimage\n"
                        "  # Or use Docker BuildKit secrets for build-time values:\n"
                        "  RUN --mount=type=secret,id=db_pass cat /run/secrets/db_pass"
                    ),
                    line_number=i,
                    evidence=stripped,
                ))
        return findings


class AddInsteadOfCopy(BaseRule):
    id = "DF004"
    name = "ADD used instead of COPY"
    config_types = ["dockerfile"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for i, line in enumerate(content.splitlines(), start=1):
            if re.match(r"^\s*ADD\s+", line, re.IGNORECASE):
                # ADD is legitimate for remote URLs and tar extraction
                rest = re.sub(r"^\s*ADD\s+", "", line, flags=re.IGNORECASE).strip()
                if not (rest.startswith("http://") or rest.startswith("https://")):
                    findings.append(Finding(
                        rule_id=self.id,
                        title=self.name,
                        severity=Severity.LOW,
                        description=(
                            "ADD can automatically extract tar archives and fetch remote URLs, "
                            "which can lead to unexpected behaviour. COPY is explicit and safer "
                            "for local file copying."
                        ),
                        remediation=(
                            "Replace ADD with COPY for local files:\n"
                            "  COPY ./app /app\n"
                            "Only use ADD when you explicitly need tar extraction or a remote URL."
                        ),
                        line_number=i,
                        evidence=line.strip(),
                    ))
        return findings


class NoHealthcheck(BaseRule):
    id = "DF005"
    name = "No HEALTHCHECK instruction"
    config_types = ["dockerfile"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        has_healthcheck = any(
            re.match(r"^\s*HEALTHCHECK\s+", line, re.IGNORECASE)
            for line in content.splitlines()
        )
        if has_healthcheck:
            return []
        return [Finding(
            rule_id=self.id,
            title=self.name,
            severity=Severity.LOW,
            description=(
                "Without a HEALTHCHECK, orchestrators (Kubernetes, Docker Swarm) cannot "
                "detect a stuck or unhealthy container and will continue sending traffic to it."
            ),
            remediation=(
                "Add a HEALTHCHECK appropriate to your service:\n"
                "  HEALTHCHECK --interval=30s --timeout=5s --retries=3 \\\n"
                "    CMD curl -f http://localhost:8080/health || exit 1"
            ),
        )]


class PrivilegedPort(BaseRule):
    id = "DF006"
    name = "Container exposes privileged port (< 1024)"
    config_types = ["dockerfile"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for i, line in enumerate(content.splitlines(), start=1):
            m = re.match(r"^\s*EXPOSE\s+(\d+)", line, re.IGNORECASE)
            if m and int(m.group(1)) < 1024:
                findings.append(Finding(
                    rule_id=self.id,
                    title=self.name,
                    severity=Severity.LOW,
                    description=(
                        f"Port {m.group(1)} is a privileged port (< 1024). Binding to privileged "
                        "ports inside a container typically requires elevated capabilities."
                    ),
                    remediation=(
                        f"Use a non-privileged port (>= 1024) inside the container and map it "
                        f"at runtime:\n  EXPOSE 8080\n  docker run -p 80:8080 myimage"
                    ),
                    line_number=i,
                    evidence=line.strip(),
                ))
        return findings


class HardcodedCredentials(BaseRule):
    id = "DF007"
    name = "Hardcoded credentials in RUN instruction"
    config_types = ["dockerfile"]

    CRED_PATTERN = re.compile(
        r"(password|passwd|secret|token|api.?key)\s*[=:]\s*\S+",
        re.IGNORECASE,
    )

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for i, line in enumerate(content.splitlines(), start=1):
            if re.match(r"^\s*RUN\s+", line, re.IGNORECASE):
                if self.CRED_PATTERN.search(line):
                    findings.append(Finding(
                        rule_id=self.id,
                        title=self.name,
                        severity=Severity.CRITICAL,
                        description=(
                            "Credentials passed to RUN instructions are stored permanently in "
                            "the image layer history and can be extracted with 'docker history'."
                        ),
                        remediation=(
                            "Use BuildKit secret mounts to pass credentials at build time:\n"
                            "  RUN --mount=type=secret,id=my_secret \\\n"
                            "      MY_SECRET=$(cat /run/secrets/my_secret) && <use it>"
                        ),
                        line_number=i,
                        evidence=line.strip()[:120],
                    ))
        return findings


class CurlPipeBash(BaseRule):
    id = "DF008"
    name = "curl | bash pattern detected"
    config_types = ["dockerfile"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        pattern = re.compile(r"curl\s+.*\|\s*(bash|sh|zsh)", re.IGNORECASE)
        for i, line in enumerate(content.splitlines(), start=1):
            if pattern.search(line):
                findings.append(Finding(
                    rule_id=self.id,
                    title=self.name,
                    severity=Severity.HIGH,
                    description=(
                        "Piping curl output directly to a shell executes arbitrary remote code "
                        "without verification. If the remote server is compromised or the URL "
                        "redirected, the container image is backdoored."
                    ),
                    remediation=(
                        "Download the script, verify its checksum, then execute:\n"
                        "  ADD https://example.com/install.sh /tmp/install.sh\n"
                        "  RUN echo '<expected_sha256>  /tmp/install.sh' | sha256sum -c - && \\\n"
                        "      bash /tmp/install.sh"
                    ),
                    line_number=i,
                    evidence=line.strip()[:120],
                ))
        return findings


class WritableRootFilesystem(BaseRule):
    id = "DF009"
    name = "No read-only filesystem instruction"
    config_types = ["dockerfile"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        # This is a reminder finding — actual read-only is enforced at runtime
        # but we can check if the image has explicit VOLUME declarations for writable paths
        # or if there's no indication of filesystem hardening
        has_volume = any(
            re.match(r"^\s*VOLUME\s+", line, re.IGNORECASE)
            for line in content.splitlines()
        )
        if has_volume:
            return []
        return [Finding(
            rule_id=self.id,
            title=self.name,
            severity=Severity.LOW,
            description=(
                "The image does not declare any VOLUME mounts. Consider enforcing a read-only "
                "root filesystem at runtime to prevent an attacker writing persistent files "
                "after a container compromise."
            ),
            remediation=(
                "Run the container with a read-only root filesystem and explicitly mount "
                "writable paths as tmpfs or named volumes:\n"
                "  docker run --read-only --tmpfs /tmp myimage\n"
                "  # Or in compose: read_only: true under the service"
            ),
        )]
