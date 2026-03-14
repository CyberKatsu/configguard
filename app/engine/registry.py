"""
Rule registry — auto-discovers every BaseRule subclass.

Rules are loaded once at startup.  To add a new rule, simply create a
subclass of BaseRule anywhere inside app/engine/rules/ and it will be
picked up automatically on the next server start.
"""
from __future__ import annotations
import importlib
import pkgutil
from pathlib import Path

from .rules.base import BaseRule
from .models import ConfigType


class RuleRegistry:
    def __init__(self) -> None:
        self._rules: list[BaseRule] = []
        self._loaded = False

    def load(self) -> None:
        """Import every module in engine/rules/ to trigger class registration."""
        if self._loaded:
            return
        rules_path = Path(__file__).parent / "rules"
        package = "app.engine.rules"
        for module_info in pkgutil.iter_modules([str(rules_path)]):
            if module_info.name == "base":
                continue
            importlib.import_module(f"{package}.{module_info.name}")

        # Collect all concrete BaseRule subclasses
        self._rules = [cls() for cls in _all_subclasses(BaseRule) if _is_concrete(cls)]
        self._loaded = True

    def rules_for(self, config_type: ConfigType) -> list[BaseRule]:
        """Return all rules that apply to the given config type."""
        if not self._loaded:
            self.load()
        return [r for r in self._rules if config_type in r.config_types]

    @property
    def all_rules(self) -> list[BaseRule]:
        if not self._loaded:
            self.load()
        return list(self._rules)

    def rule_count_for(self, config_type: ConfigType) -> int:
        return len(self.rules_for(config_type))


def _all_subclasses(cls):
    """Recursively collect all subclasses of cls."""
    for sub in cls.__subclasses__():
        yield sub
        yield from _all_subclasses(sub)


def _is_concrete(cls) -> bool:
    """True if the class has all required attributes and is not abstract."""
    return (
        not getattr(cls, "__abstractmethods__", None)
        and hasattr(cls, "id")
        and hasattr(cls, "name")
        and hasattr(cls, "config_types")
    )


# Singleton used across the app
registry = RuleRegistry()
