"""Per-tool fail-open / fail-closed behaviour when KAVACH cannot evaluate a call (see docs/FAIL_MODES.md).

Rule of thumb, configured in config/fail_modes.yaml: reads of Public/Internal data fail OPEN with MONITOR (the
data is already broadly available inside the company, and blocking would break work for no security gain); every
write, egress, privilege or money action, and every read of Confidential/Restricted data, fails CLOSED with BLOCK.
Identity verification failures always fail closed and are not configurable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from kavach.catalog import ResourceInfo, rank
from kavach.tools import ToolSemantics


@dataclass
class FailModes:
    open_read_max_classification: int = 1  # Internal
    overrides: dict[str, str] = field(default_factory=dict)  # tool -> open | closed

    @classmethod
    def load(cls, path: Path) -> FailModes:
        if not path.is_file():
            return cls()
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        modes = {str(k): str(v).lower() for k, v in (data.get("overrides") or {}).items()}
        bad = {k: v for k, v in modes.items() if v not in ("open", "closed")}
        if bad:
            raise ValueError(f"{path}: fail modes must be 'open' or 'closed': {bad}")
        return cls(rank(data.get("open_read_max_classification", "Internal")), modes)

    def continues_without_audit(self, sem: ToolSemantics, resource: ResourceInfo) -> bool:
        """While the audit log cannot be written, only reads of data at or below the fail-open threshold (Public and
        Internal by default) go on. A change, or a read of Confidential/Restricted data, that nobody could prove later
        is refused until a write succeeds again."""
        return not sem.state_changing and resource.rank <= self.open_read_max_classification

    def mode(self, tool: str, sem: ToolSemantics, resource: ResourceInfo) -> str:
        if tool in self.overrides:
            return self.overrides[tool]
        if sem.action == "read" and resource.rank <= self.open_read_max_classification:
            return "open"
        return "closed"
