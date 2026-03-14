"""
Docker Compose security rules.
Rule IDs: DC001 – DC008
"""
from __future__ import annotations
import re
from ..rules.base import BaseRule
from ..models import Finding, Severity


def _services(parsed: dict) -> dict:
    """Safe accessor for the services dict."""
    return parsed.get("services") or {}


class PrivilegedMode(BaseRule):
    id = "DC001"
    name = "Service running in privileged mode"
    config_types = ["docker-compose"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for svc_name, svc in _services(parsed).items():
            if isinstance(svc, dict) and svc.get("privileged") is True:
                line_no = self._find_line(content, "privileged: true")
                findings.append(Finding(
                    rule_id=self.id,
                    title=self.name,
                    severity=Severity.CRITICAL,
                    description=(
                        f"Service '{svc_name}' runs with privileged: true, giving it full access "
                        "to the host kernel. This effectively disables all container isolation."
                    ),
                    remediation=(
                        "Remove 'privileged: true' and use targeted capabilities instead:\n"
                        "  cap_add:\n"
                        "    - NET_ADMIN   # only if truly needed\n"
                        "  cap_drop:\n"
                        "    - ALL         # drop everything first"
                    ),
                    line_number=line_no,
                    evidence=f"services.{svc_name}.privileged: true",
                ))
        return findings


class AllPortsExposed(BaseRule):
    id = "DC002"
    name = "Service binding to all interfaces (0.0.0.0)"
    config_types = ["docker-compose"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for svc_name, svc in _services(parsed).items():
            if not isinstance(svc, dict):
                continue
            ports = svc.get("ports") or []
            for port in ports:
                port_str = str(port)
                if port_str.startswith("0.0.0.0:") or re.match(r"^\d+:\d+$", port_str):
                    findings.append(Finding(
                        rule_id=self.id,
                        title=self.name,
                        severity=Severity.HIGH,
                        description=(
                            f"Service '{svc_name}' port mapping '{port_str}' binds to all network "
                            "interfaces, including external ones. This exposes the port publicly "
                            "unless a firewall rule blocks it."
                        ),
                        remediation=(
                            "Bind to localhost or a specific interface:\n"
                            f"  ports:\n"
                            f"    - '127.0.0.1:{port_str}'"
                        ),
                        line_number=self._find_line(content, port_str),
                        evidence=f"services.{svc_name}.ports: {port_str}",
                    ))
        return findings


class HostNetworkMode(BaseRule):
    id = "DC003"
    name = "Service using host network mode"
    config_types = ["docker-compose"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for svc_name, svc in _services(parsed).items():
            if isinstance(svc, dict) and svc.get("network_mode") == "host":
                findings.append(Finding(
                    rule_id=self.id,
                    title=self.name,
                    severity=Severity.HIGH,
                    description=(
                        f"Service '{svc_name}' uses network_mode: host, bypassing Docker's "
                        "network namespace. All host ports are accessible to the container."
                    ),
                    remediation=(
                        "Remove network_mode: host and use explicit port mappings:\n"
                        "  ports:\n"
                        "    - '127.0.0.1:8080:8080'"
                    ),
                    line_number=self._find_line(content, "network_mode: host"),
                    evidence=f"services.{svc_name}.network_mode: host",
                ))
        return findings


class MissingResourceLimits(BaseRule):
    id = "DC004"
    name = "No resource limits defined"
    config_types = ["docker-compose"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for svc_name, svc in _services(parsed).items():
            if not isinstance(svc, dict):
                continue
            deploy = svc.get("deploy") or {}
            limits = deploy.get("resources", {}).get("limits") if deploy else None
            mem_limit = svc.get("mem_limit")
            if not limits and not mem_limit:
                findings.append(Finding(
                    rule_id=self.id,
                    title=self.name,
                    severity=Severity.MEDIUM,
                    description=(
                        f"Service '{svc_name}' has no CPU or memory limits. A runaway process "
                        "or DoS attack can exhaust host resources and bring down all services."
                    ),
                    remediation=(
                        f"Add resource limits under the deploy key:\n"
                        f"  services:\n"
                        f"    {svc_name}:\n"
                        f"      deploy:\n"
                        f"        resources:\n"
                        f"          limits:\n"
                        f"            cpus: '0.50'\n"
                        f"            memory: 512M"
                    ),
                    evidence=f"services.{svc_name}: no resource limits",
                ))
        return findings


class SecretsInEnvironment(BaseRule):
    id = "DC005"
    name = "Potential secret in environment variables"
    config_types = ["docker-compose"]

    SECRET_PATTERN = re.compile(
        r"(password|passwd|secret|api.?key|token|private.?key|auth.?key|"
        r"db.?pass|access.?key|aws.?secret)",
        re.IGNORECASE,
    )

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for svc_name, svc in _services(parsed).items():
            if not isinstance(svc, dict):
                continue
            env = svc.get("environment") or {}
            env_items = env.items() if isinstance(env, dict) else (
                (e.split("=", 1)[0], e.split("=", 1)[1] if "=" in e else "")
                for e in env
            )
            for key, value in env_items:
                if self.SECRET_PATTERN.search(str(key)):
                    line_no = self._find_line(content, str(key))
                    findings.append(Finding(
                        rule_id=self.id,
                        title=self.name,
                        severity=Severity.CRITICAL,
                        description=(
                            f"Service '{svc_name}' environment variable '{key}' appears to "
                            "contain a secret. Environment variables are visible in "
                            "'docker inspect' and process listings."
                        ),
                        remediation=(
                            "Use Docker secrets or a secrets manager instead:\n"
                            "  secrets:\n"
                            f"    {key.lower()}:\n"
                            "      external: true\n"
                            "Then reference it in the service:\n"
                            "  secrets:\n"
                            f"    - {key.lower()}"
                        ),
                        line_number=line_no,
                        evidence=f"services.{svc_name}.environment.{key}",
                    ))
        return findings


class CapabilityAddAll(BaseRule):
    id = "DC006"
    name = "Service adds all Linux capabilities (cap_add: ALL)"
    config_types = ["docker-compose"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for svc_name, svc in _services(parsed).items():
            if not isinstance(svc, dict):
                continue
            cap_add = svc.get("cap_add") or []
            if "ALL" in [str(c).upper() for c in cap_add]:
                findings.append(Finding(
                    rule_id=self.id,
                    title=self.name,
                    severity=Severity.CRITICAL,
                    description=(
                        f"Service '{svc_name}' adds ALL Linux capabilities. This grants the "
                        "container near-root privileges on the host kernel."
                    ),
                    remediation=(
                        "Drop ALL capabilities, then add only what is required:\n"
                        "  cap_drop:\n"
                        "    - ALL\n"
                        "  cap_add:\n"
                        "    - NET_BIND_SERVICE   # example: only if needed"
                    ),
                    line_number=self._find_line(content, "ALL"),
                    evidence=f"services.{svc_name}.cap_add: ALL",
                ))
        return findings


class HostPathMount(BaseRule):
    id = "DC007"
    name = "Sensitive host path mounted into container"
    config_types = ["docker-compose"]

    SENSITIVE_PATHS = ["/etc", "/var/run/docker.sock", "/proc", "/sys", "/root", "/boot"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for svc_name, svc in _services(parsed).items():
            if not isinstance(svc, dict):
                continue
            volumes = svc.get("volumes") or []
            for vol in volumes:
                vol_str = str(vol)
                host_path = vol_str.split(":")[0]
                for sensitive in self.SENSITIVE_PATHS:
                    if host_path.startswith(sensitive):
                        findings.append(Finding(
                            rule_id=self.id,
                            title=self.name,
                            severity=Severity.CRITICAL if "docker.sock" in host_path else Severity.HIGH,
                            description=(
                                f"Service '{svc_name}' mounts sensitive host path '{host_path}'. "
                                + ("Mounting the Docker socket gives the container full control "
                                   "over the Docker daemon (container escape)."
                                   if "docker.sock" in host_path else
                                   f"Access to '{host_path}' may allow reading sensitive host files.")
                            ),
                            remediation=(
                                "Remove this volume mount if not strictly required. "
                                "If the Docker socket is needed (e.g. for a CI agent), "
                                "consider using a Docker socket proxy like Tecnativa/docker-socket-proxy "
                                "that restricts the API surface."
                            ),
                            line_number=self._find_line(content, host_path),
                            evidence=vol_str,
                        ))
        return findings


class NoReadOnlyFilesystem(BaseRule):
    id = "DC008"
    name = "Container filesystem not set to read-only"
    config_types = ["docker-compose"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for svc_name, svc in _services(parsed).items():
            if not isinstance(svc, dict):
                continue
            if not svc.get("read_only"):
                findings.append(Finding(
                    rule_id=self.id,
                    title=self.name,
                    severity=Severity.LOW,
                    description=(
                        f"Service '{svc_name}' does not set read_only: true. "
                        "A writable root filesystem allows an attacker to persist tools, "
                        "backdoors, or modified binaries after a container compromise."
                    ),
                    remediation=(
                        f"Enable read-only filesystem and use tmpfs for runtime writes:\n"
                        f"  services:\n"
                        f"    {svc_name}:\n"
                        f"      read_only: true\n"
                        f"      tmpfs:\n"
                        f"        - /tmp\n"
                        f"        - /run"
                    ),
                    evidence=f"services.{svc_name}: read_only not set",
                ))
        return findings
