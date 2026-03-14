from __future__ import annotations
from abc import ABC, abstractmethod
from ..models import Finding, ConfigType


class BaseRule(ABC):
    """
    Abstract base for all ConfigGuard security rules.

    To add a new rule:
      1. Create a class in the appropriate rules/<config_type>.py file
      2. Inherit from BaseRule
      3. Set class attributes: id, name, config_types
      4. Implement check(content, parsed) -> list[Finding]
      5. That's it — the registry auto-discovers it.

    Example:
        class NoRootUser(BaseRule):
            id = "DF001"
            name = "Container running as root"
            config_types = ["dockerfile"]

            def check(self, content: str, parsed: dict) -> list[Finding]:
                ...
    """

    # --- Required class attributes ---
    id: str                          # Unique rule ID, e.g. "DF001"
    name: str                        # Human-readable rule name
    config_types: list[ConfigType]   # Which config types this rule applies to

    @abstractmethod
    def check(self, content: str, parsed: dict) -> list[Finding]:
        """
        Run the check against a config.

        Args:
            content: Raw string content of the config file.
            parsed:  Parsed representation (dict for YAML/compose,
                     list of lines for Dockerfile/nginx, empty dict
                     if parsing failed).

        Returns:
            A (possibly empty) list of Finding objects.
        """
        ...

    # --- Helpers available to all rules ---

    def _find_line(self, content: str, snippet: str) -> int | None:
        """Return the 1-based line number of the first occurrence of snippet."""
        for i, line in enumerate(content.splitlines(), start=1):
            if snippet in line:
                return i
        return None

    def _lines_matching(self, content: str, predicate) -> list[tuple[int, str]]:
        """Return [(line_no, line_text), ...] for every line where predicate(line) is True."""
        return [
            (i, line)
            for i, line in enumerate(content.splitlines(), start=1)
            if predicate(line)
        ]
