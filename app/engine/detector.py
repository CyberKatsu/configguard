"""
Detects the config type from raw content using heuristics.
Order matters — most specific checks first.
"""
from __future__ import annotations
import re
from .models import ConfigType


def detect_config_type(content: str) -> ConfigType:
    """
    Attempt to auto-detect the configuration type.
    Returns one of: 'dockerfile', 'docker-compose', 'nginx', 'generic'.
    """
    text = content.strip()
    lines = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]

    if _is_dockerfile(text, lines):
        return "dockerfile"
    if _is_docker_compose(text, lines):
        return "docker-compose"
    if _is_nginx(text, lines):
        return "nginx"
    return "generic"


def _is_dockerfile(text: str, lines: list[str]) -> bool:
    dockerfile_instructions = {
        "FROM", "RUN", "CMD", "LABEL", "EXPOSE", "ENV", "ADD",
        "COPY", "ENTRYPOINT", "VOLUME", "USER", "WORKDIR", "ARG",
        "ONBUILD", "STOPSIGNAL", "HEALTHCHECK", "SHELL",
    }
    leading_keywords = sum(
        1 for line in lines
        if re.match(r"^([A-Z]+)\s", line) and line.split()[0] in dockerfile_instructions
    )
    return leading_keywords >= 2 or (leading_keywords >= 1 and text.lower().startswith("from "))


def _is_docker_compose(text: str, lines: list[str]) -> bool:
    compose_signals = ["services:", "version:", "networks:", "volumes:"]
    hits = sum(1 for s in compose_signals if s in text)
    # Also look for indented service definitions typical of compose files
    has_image_or_build = bool(re.search(r"^\s+(image:|build:)", text, re.MULTILINE))
    return hits >= 2 or (hits >= 1 and has_image_or_build)


def _is_nginx(text: str, lines: list[str]) -> bool:
    nginx_signals = [
        "server {", "http {", "location /", "listen ", "server_name ",
        "proxy_pass ", "upstream ", "root ", "nginx",
    ]
    hits = sum(1 for s in nginx_signals if s in text)
    # Nginx uses C-style blocks
    has_blocks = "{" in text and "}" in text
    return hits >= 2 and has_blocks
