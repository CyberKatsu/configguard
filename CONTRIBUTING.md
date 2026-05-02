# Contributing to ConfigGuard

Thank you for your interest in ConfigGuard! This document provides guidelines and instructions for contributing.

## Getting started

1. Fork the repository
2. Clone your fork: `git clone https://github.com/your-username/configguard.git`
3. Create a feature branch: `git checkout -b feature/your-feature-name`
4. Set up the development environment:
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # or .venv\Scripts\activate on Windows
   pip install -r requirements.txt
   ```

## Running tests

```bash
pytest tests/ -v
```

All tests must pass before submitting a PR.

## Adding a new security rule

ConfigGuard's rule system is designed to be extensible. Adding a new check requires writing one class.

### Step 1: Choose the right file

- `app/engine/rules/dockerfile.py` — Dockerfile-specific checks
- `app/engine/rules/docker_compose.py` — docker-compose.yml checks
- `app/engine/rules/nginx.py` — nginx.conf checks
- `app/engine/rules/generic.py` — checks that apply across all config types

### Step 2: Create a rule class

```python
from ..rules.base import BaseRule
from ..models import Finding, Severity

class YourNewRule(BaseRule):
    id = "DF010"  # unique ID
    name = "Your rule name"
    config_types = ["dockerfile"]  # applicable config types
    
    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        # Your detection logic here
        return findings
```

### Step 3: Add tests

Create tests in `tests/test_rules.py`:

```python
def test_your_new_rule(self):
    content = "..."  # test case
    report = scan(content, "dockerfile")
    assert "DF010" in [f["rule_id"] for f in report.findings]
```

### Step 4: Submit your PR

- Include a clear description of the security issue
- Reference any relevant CVEs or security advisories
- Ensure all tests pass
- Update the rule count in README.md if needed

## Code style

- Use type hints in all functions
- Follow PEP 8
- Keep functions small and focused
- Add docstrings to public functions

## Reporting security issues

**Do not** open a public GitHub issue for security vulnerabilities. Instead, email the maintainer directly or use GitHub's private vulnerability reporting feature.

## Licensing

By contributing to ConfigGuard, you agree that your contributions will be licensed under the GNU General Public License v3. See [LICENSE](LICENSE) for details.

## Questions?

Feel free to open a discussion or issue with questions about contributing.
