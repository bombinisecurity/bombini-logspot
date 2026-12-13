from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml


class RuleCatalog:
    def __init__(self, rules_dir: Path) -> None:
        self.rules: list[dict[str, Any]] = []
        self.by_name: dict[str, list[int]] = defaultdict(list)

        self.macros: list[dict[str, Any]] = []
        self.lists: list[dict[str, Any]] = []

        self._load(rules_dir)

    def _load(self, rules_dir: Path) -> None:
        if not rules_dir.is_dir():
            raise NotADirectoryError(rules_dir)

        files = sorted(
            path
            for path in rules_dir.iterdir()
            if path.is_file()
            and path.suffix.lower() in {".yaml", ".yml"}
            and path.name.lower() not in {"config.yaml", "config.yml"}
        )

        for path in files:
            self._load_file(path)

    def _load_file(self, path: Path) -> None:
        with path.open(encoding="utf-8") as file:
            config = yaml.safe_load(file)

        if config is None:
            return

        if not isinstance(config, dict):
            raise ValueError(f"{path}: expected YAML mapping at top level")

        # Preserve original macro and list definitions.
        for macro in config.get("macros", []):
            self.macros.append(
                {
                    **macro,
                    "source": path.name,
                }
            )

        for item in config.get("lists", []):
            self.lists.append(
                {
                    **item,
                    "source": path.name,
                }
            )

        # Every other top-level section is treated as a hook.
        for hook, section in config.items():
            if hook in {"macros", "lists"}:
                continue

            if not isinstance(section, dict):
                continue

            for rule in section.get("rules", []):
                if not isinstance(rule, dict) or "rule" not in rule:
                    raise ValueError(f"{path}: invalid rule in hook {hook!r}")

                entry = {
                    "name": rule["rule"],
                    "hook": hook,
                    "scope": rule.get("scope"),
                    "event": rule.get("event"),
                    "hook_enabled": section.get("enabled"),
                    "sandbox": section.get("sandbox"),
                    "source": path.name,
                }

                index = len(self.rules)
                self.rules.append(entry)
                self.by_name[entry["name"]].append(index)

    def get_rule(self, name: str) -> dict[str, Any] | None:
        indexes = self.by_name.get(name, [])

        if not indexes:
            return None

        if len(indexes) > 1:
            raise ValueError(f"Ambiguous rule name: {name}")

        return self.rules[indexes[0]]

    def has_rule(self, name: str) -> bool:
        return bool(self.by_name.get(name))

    def get_rules(self, names: list[str]) -> list[dict[str, Any]]:
        return [self.rules[index] for name in names for index in self.by_name.get(name, [])]

    def get_macros(self) -> list[dict[str, Any]]:
        return self.macros

    def get_lists(self) -> list[dict[str, Any]]:
        return self.lists

    def __len__(self) -> int:
        return len(self.rules)
