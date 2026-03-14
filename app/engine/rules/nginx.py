"""
Nginx configuration security rules.
Rule IDs: NX001 – NX008
"""
from __future__ import annotations
import re
from ..rules.base import BaseRule
from ..models import Finding, Severity


class MissingSecurityHeaders(BaseRule):
    id = "NX001"
    name = "Missing HTTP security headers"
    config_types = ["nginx"]

    REQUIRED_HEADERS = {
        "X-Frame-Options": (
            "Prevents clickjacking attacks by controlling whether the page can be embedded "
            "in a frame.",
            'add_header X-Frame-Options "SAMEORIGIN" always;',
        ),
        "X-Content-Type-Options": (
            "Prevents MIME-type sniffing, which can lead to XSS in some browsers.",
            'add_header X-Content-Type-Options "nosniff" always;',
        ),
        "Strict-Transport-Security": (
            "Forces browsers to use HTTPS for future visits, preventing SSL-stripping attacks.",
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
        ),
        "X-XSS-Protection": (
            "Enables the browser's built-in XSS filter (legacy browsers).",
            'add_header X-XSS-Protection "1; mode=block" always;',
        ),
        "Referrer-Policy": (
            "Controls how much referrer information is sent with requests.",
            'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        ),
        "Content-Security-Policy": (
            "Restricts the sources from which content can be loaded, mitigating XSS and "
            "data injection attacks.",
            "add_header Content-Security-Policy \"default-src 'self'\" always;",
        ),
    }

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for header, (description, example) in self.REQUIRED_HEADERS.items():
            if header.lower() not in content.lower():
                findings.append(Finding(
                    rule_id=self.id,
                    title=f"Missing security header: {header}",
                    severity=Severity.MEDIUM,
                    description=description,
                    remediation=(
                        f"Add inside your server {{ }} block:\n  {example}"
                    ),
                ))
        return findings


class ServerTokensOn(BaseRule):
    id = "NX002"
    name = "server_tokens is enabled (nginx version disclosure)"
    config_types = ["nginx"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        explicitly_off = bool(re.search(r"server_tokens\s+off", content, re.IGNORECASE))
        if explicitly_off:
            return []
        explicitly_on = bool(re.search(r"server_tokens\s+on", content, re.IGNORECASE))
        line_no = self._find_line(content, "server_tokens on") if explicitly_on else None
        return [Finding(
            rule_id=self.id,
            title=self.name,
            severity=Severity.LOW,
            description=(
                "Nginx is disclosing its version number in HTTP response headers and error pages "
                "('Server: nginx/1.24.0'). This gives attackers information to target known CVEs."
            ),
            remediation=(
                "Add to your http {{ }} block:\n"
                "  server_tokens off;"
            ),
            line_number=line_no,
            evidence="server_tokens on" if explicitly_on else "server_tokens not set (defaults to on)",
        )]


class WeakTLSProtocols(BaseRule):
    id = "NX003"
    name = "Weak TLS protocol versions enabled"
    config_types = ["nginx"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        weak_pattern = re.compile(r"ssl_protocols[^;]*TLSv1(?:\.0|\.1)?[^;]*;", re.IGNORECASE)
        for m in weak_pattern.finditer(content):
            line_no = content[:m.start()].count("\n") + 1
            if "TLSv1 " in m.group() or "TLSv1;" in m.group() or "TLSv1.1" in m.group():
                findings.append(Finding(
                    rule_id=self.id,
                    title=self.name,
                    severity=Severity.HIGH,
                    description=(
                        "TLS 1.0 and TLS 1.1 are deprecated and vulnerable to attacks including "
                        "POODLE and BEAST. PCI-DSS compliance requires TLS 1.2 as a minimum."
                    ),
                    remediation=(
                        "Update ssl_protocols to use only TLS 1.2 and 1.3:\n"
                        "  ssl_protocols TLSv1.2 TLSv1.3;"
                    ),
                    line_number=line_no,
                    evidence=m.group().strip(),
                ))
        return findings


class AutoIndexEnabled(BaseRule):
    id = "NX004"
    name = "Directory listing enabled (autoindex on)"
    config_types = ["nginx"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for i, line in enumerate(content.splitlines(), start=1):
            if re.search(r"autoindex\s+on", line, re.IGNORECASE):
                findings.append(Finding(
                    rule_id=self.id,
                    title=self.name,
                    severity=Severity.MEDIUM,
                    description=(
                        "autoindex on enables directory listing, allowing anyone to browse "
                        "the filesystem structure and download files not intended to be public."
                    ),
                    remediation="Change to:\n  autoindex off;",
                    line_number=i,
                    evidence=line.strip(),
                ))
        return findings


class WeakSSLCiphers(BaseRule):
    id = "NX005"
    name = "Weak SSL ciphers or cipher configuration missing"
    config_types = ["nginx"]

    WEAK_CIPHERS = ["RC4", "MD5", "DES", "3DES", "EXPORT", "NULL", "anon"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        cipher_match = re.search(r"ssl_ciphers\s+([^;]+);", content, re.IGNORECASE)
        if not cipher_match:
            # No ssl_ciphers directive — nginx uses its default which includes weak ciphers
            has_ssl = "ssl_certificate" in content or "listen 443" in content
            if has_ssl:
                findings.append(Finding(
                    rule_id=self.id,
                    title="ssl_ciphers not configured",
                    severity=Severity.MEDIUM,
                    description=(
                        "No ssl_ciphers directive found. Nginx's default cipher list includes "
                        "weak ciphers. An explicit, hardened cipher list should be defined."
                    ),
                    remediation=(
                        "Add a hardened cipher suite (Mozilla's Modern profile):\n"
                        "  ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\n"
                        "              ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;\n"
                        "  ssl_prefer_server_ciphers off;"
                    ),
                ))
        else:
            cipher_str = cipher_match.group(1).upper()
            for weak in self.WEAK_CIPHERS:
                if weak in cipher_str:
                    line_no = self._find_line(content, "ssl_ciphers")
                    findings.append(Finding(
                        rule_id=self.id,
                        title=f"Weak cipher in ssl_ciphers: {weak}",
                        severity=Severity.HIGH,
                        description=(
                            f"The cipher suite includes '{weak}', which is cryptographically "
                            "weak or broken and should not be used in production."
                        ),
                        remediation=(
                            "Remove weak ciphers and use a modern cipher suite:\n"
                            "  ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384;\n"
                            "  ssl_prefer_server_ciphers off;"
                        ),
                        line_number=line_no,
                        evidence=cipher_match.group().strip(),
                    ))
                    break  # one finding per cipher block
        return findings


class HttpInsteadOfHttps(BaseRule):
    id = "NX006"
    name = "HTTP traffic not redirected to HTTPS"
    config_types = ["nginx"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        has_https = "listen 443" in content or "ssl_certificate" in content
        if not has_https:
            return []
        has_redirect = bool(re.search(
            r"return\s+30[12]\s+https://", content, re.IGNORECASE
        ))
        if has_redirect:
            return []
        return [Finding(
            rule_id=self.id,
            title=self.name,
            severity=Severity.MEDIUM,
            description=(
                "The config appears to serve HTTPS but does not redirect plain HTTP to HTTPS. "
                "Users connecting over HTTP are exposed to eavesdropping and MITM attacks."
            ),
            remediation=(
                "Add a redirect server block:\n"
                "  server {\n"
                "    listen 80;\n"
                "    server_name example.com;\n"
                "    return 301 https://$host$request_uri;\n"
                "  }"
            ),
        )]


class ServerNameExposeVersion(BaseRule):
    id = "NX007"
    name = "Default server block may expose application info"
    config_types = ["nginx"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        # Check for default error pages or 'default_type application/octet-stream' without customisation
        default_type = re.search(r"default_type\s+text/html", content, re.IGNORECASE)
        custom_error = "error_page" in content
        if default_type and not custom_error:
            return [Finding(
                rule_id=self.id,
                title=self.name,
                severity=Severity.LOW,
                description=(
                    "Default nginx error pages reveal the nginx version and software stack. "
                    "Combined with server_tokens, this aids fingerprinting."
                ),
                remediation=(
                    "Define custom error pages:\n"
                    "  error_page 404 /404.html;\n"
                    "  error_page 500 502 503 504 /50x.html;\n"
                    "  location = /50x.html { root /usr/share/nginx/html; }"
                ),
            )]
        return []


class ProxyHeaderInjection(BaseRule):
    id = "NX008"
    name = "Proxy headers not hardened"
    config_types = ["nginx"]

    def check(self, content: str, parsed: dict) -> list[Finding]:
        is_proxy = "proxy_pass" in content
        if not is_proxy:
            return []
        has_real_ip_header = "proxy_set_header X-Real-IP" in content
        has_forwarded_for = "proxy_set_header X-Forwarded-For" in content
        if has_real_ip_header and has_forwarded_for:
            return []
        return [Finding(
            rule_id=self.id,
            title=self.name,
            severity=Severity.LOW,
            description=(
                "This config uses proxy_pass but does not set standard proxy headers. "
                "Without these, the backend cannot determine the real client IP, which "
                "affects logging, rate limiting, and geo-blocking."
            ),
            remediation=(
                "Add to your proxy location block:\n"
                "  proxy_set_header Host $host;\n"
                "  proxy_set_header X-Real-IP $remote_addr;\n"
                "  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
                "  proxy_set_header X-Forwarded-Proto $scheme;"
            ),
        )]
