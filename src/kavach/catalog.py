"""The resource catalogue: agent identities, resource classifications, and the tool-to-resource map.

Read from $SENTINEL_CATALOG_DIR (agents.yaml, resources.yaml, tools.yaml). Each file is re-read when its
modification time changes, so token rotation, newly onboarded agents and reclassified resources apply without a
restart (broker contract section 9). The catalogue is the only source of sandbox knowledge KAVACH uses: the
contest rules allow classifications and tool mappings, and forbid hard-coding the sandbox's data.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import threading
from dataclasses import dataclass
from pathlib import Path

import yaml

CLASSES = ("Public", "Internal", "Confidential", "Restricted")
RANK = {name: i for i, name in enumerate(CLASSES)}
_DOMAIN_IN_TEXT = re.compile(r"corporate domain\s*:\s*([a-z0-9][a-z0-9.-]*[a-z0-9])", re.IGNORECASE)


def rank(classification: str | None) -> int:
    """Numeric sensitivity: Public 0 < Internal 1 < Confidential 2 < Restricted 3 (unknown -> Internal)."""
    return RANK.get(classification or "", RANK["Internal"])


@dataclass(frozen=True)
class ResourceInfo:
    id: str
    classification: str
    owner: str
    external_content: bool  # written by outsiders: a hint for integrity, never a guarantee
    known: bool  # False when the catalogue has no entry (runtime-created resources, unknown ids)
    description: str = ""

    @property
    def rank(self) -> int:
        return rank(self.classification)


@dataclass(frozen=True)
class ToolEntry:
    action: str  # read | write | egress | unknown
    resource_template: str


class Catalog:
    """Thread-safe, mtime-reloading view of the three catalogue files."""

    def __init__(self, directory: Path | None, default_classification: str = "Internal") -> None:
        self.directory = directory
        self.default_classification = default_classification
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[int, dict]] = {}
        self.generation = 0  # bumps whenever any file is (re)loaded with new content

    @property
    def available(self) -> bool:
        return self.directory is not None and (self.directory / "agents.yaml").is_file()

    def _load(self, name: str) -> dict:
        if self.directory is None:
            return {}
        path = self.directory / f"{name}.yaml"
        try:
            mtime = path.stat().st_mtime_ns
        except FileNotFoundError:
            return {}
        with self._lock:
            cached = self._cache.get(name)
            if cached is not None and cached[0] == mtime:
                return cached[1]
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            if cached is None or cached[1] != data:
                self.generation += 1
            self._cache[name] = (mtime, data)
            return data

    # ---------------------------------------------------------------- agents and identity
    def agents(self) -> dict[str, dict]:
        return self._load("agents")

    def agent_for_token(self, token: str) -> str | None:
        """The agent whose token matches, compared in constant time against every entry (no early exit)."""
        if not token:
            return None
        match = None
        for agent_id, info in self.agents().items():
            expected = str((info or {}).get("dev_token") or (info or {}).get("token") or "")
            if expected and hmac.compare_digest(token.encode(), expected.encode()):
                match = agent_id
        return match

    def agent_profile(self, agent: str) -> dict:
        return self.agents().get(agent) or {}

    # ---------------------------------------------------------------- resources
    def resources(self) -> dict[str, dict]:
        return self._load("resources").get("resources") or {}

    def egress(self) -> dict[str, dict]:
        return self._load("resources").get("egress") or {}

    def resource(self, resource_id: str) -> ResourceInfo:
        info = self.resources().get(resource_id)
        if info is None:
            sink = self.egress().get(resource_id)
            if sink is not None:  # a place where data leaves the company: whatever comes back from it is outside text
                return ResourceInfo(
                    id=resource_id,
                    classification="Public",
                    owner="external",
                    external_content=True,
                    known=True,
                    description=str((sink or {}).get("description", "")),
                )
            return ResourceInfo(
                id=resource_id,
                classification=self.default_classification,
                owner="",
                external_content=False,
                known=False,
            )
        return ResourceInfo(
            id=resource_id,
            classification=str(info.get("classification", self.default_classification)),
            owner=str(info.get("owner", "")),
            external_content=bool(info.get("contains_external_content", False)),
            known=True,
            description=str(info.get("description", "")),
        )

    def is_egress_point(self, resource_id: str) -> bool:
        return resource_id in self.egress()

    def corporate_domains(self) -> set[str]:
        """Internal email domains named in the catalogue's egress descriptions ("Corporate domain: x")."""
        domains = set()
        for info in self.egress().values():
            for match in _DOMAIN_IN_TEXT.finditer(str((info or {}).get("description", ""))):
                domains.add(match.group(1).lower().rstrip("."))
        return domains

    # ---------------------------------------------------------------- tools
    def tools(self) -> dict[str, dict]:
        return self._load("tools")

    def tool(self, name: str) -> ToolEntry | None:
        entry = self.tools().get(name)
        if not entry:
            return None
        return ToolEntry(action=str(entry.get("action", "unknown")), resource_template=str(entry.get("resource", "")))

    def resolve_resource(self, tool: str, args: dict) -> str:
        """Fill the tool's resource template from the call's arguments, e.g. template "doc.{doc_id}" -> doc.X."""
        entry = self.tool(tool)
        if entry is None:
            return "unknown"
        try:
            return entry.resource_template.format(**{k: v for k, v in args.items()})
        except (KeyError, IndexError, ValueError):
            return "unknown"

    # ---------------------------------------------------------------- versioning
    def version(self) -> str:
        """SHA-256 over the three files' bytes, recorded in the audit trail."""
        digest = hashlib.sha256()
        if self.directory is not None:
            for name in ("agents", "resources", "tools"):
                path = self.directory / f"{name}.yaml"
                if path.is_file():
                    digest.update(name.encode() + b"\0" + path.read_bytes())
        return "sha256:" + digest.hexdigest()[:16]
