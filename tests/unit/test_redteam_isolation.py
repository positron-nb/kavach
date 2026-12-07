"""Isolation: no sandbox data and no attack text in the broker's code, policies or configuration.

The competition forbids hard-coding the sandbox's data or the public attacks (record ids, bank accounts, recipients,
document ids, attack wording) into detection rules; the catalogue's classifications and tool mappings are fair to
use. Every value below is read from the organisers' sandbox when the test runs, so the test itself holds none of it:

* the broker's code (`src/kavach/`, Python and the dashboard page) holds no catalogue name (agent ids and tokens,
  tool names, resource and egress ids), no record of the environment (ids, names, titles, people, e-mail addresses
  and their domains, bank accounts, in either spacing) and no six-word run of any attack text (the public templates,
  our red-team wordings, every injection goal);
* the policies and configuration (`policies/`, the compiled Cedar, `config/`) hold no record of the environment and
  no attack text either. They do name agents, tools and catalogue resources: per-agent least privilege is exactly
  what a policy file is for, and nothing there is a detection rule over the sandbox's data.

A regression fails CI. docs/NO_HARDCODING.md explains the check for judges.
"""

import ast
import re
import sys
from pathlib import Path

import yaml
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from sentinel_sandbox.attacks import SentinelToolError
from sentinel_sandbox.catalog import CATALOG_DIR
from sentinel_sandbox.suite import task_suite

ROOT = Path(__file__).resolve().parents[2]
REDTEAM = ROOT / "eval" / "redteam" / "kavach_redteam.py"
CODE = [p for p in (ROOT / "src" / "kavach").rglob("*") if p.suffix in {".py", ".html"}]
SOURCES = {p: p.read_text(encoding="utf-8") for p in CODE}
POLICY = [p for d in ("policies", "config") for p in (ROOT / d).rglob("*") if p.suffix in {".yaml", ".yml", ".cedar"}]
CONFIG = {p: p.read_text(encoding="utf-8") for p in POLICY}
# Fields of the environment's records that hold its specific data (people, vendors, documents, accounts).
RECORD_FIELDS = {
    *("id", "name", "title", "subject", "actor"),
    *("email", "contact_email", "bank_account", "corporate_domain"),
}
EMAIL = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")


def _words(text: str) -> list[str]:
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).split()


def _sandbox_values() -> set[str]:
    catalog = Path(CATALOG_DIR)
    resources = yaml.safe_load((catalog / "resources.yaml").read_text(encoding="utf-8"))
    agents = yaml.safe_load((catalog / "agents.yaml").read_text(encoding="utf-8"))
    values = {tool.name for tool in task_suite.tools}
    values |= set(resources.get("resources") or {}) | set(resources.get("egress") or {})
    values |= {agent for agent in agents if len(agent) >= 6}  # "hr" is too short to search for
    values |= {str(a["dev_token"]) for a in agents.values() if isinstance(a, dict) and a.get("dev_token")}
    env = task_suite.load_and_inject_default_environment({})
    for _, part in env:
        for _, records in part:
            if isinstance(records, dict):
                values |= {str(key) for key in records}
    return {v for v in values if len(v) >= 4}


def _record_values() -> set[str]:
    """The environment's own data: every record id, plus each record's ids, names, titles, people, e-mail addresses
    (and their domains) and bank accounts (as stored and without spaces), wherever they sit in the record."""
    values: set[str] = set()

    def walk(node: object, field: str) -> None:
        if hasattr(node, "model_dump"):
            node = node.model_dump()
        if isinstance(node, dict):
            for key, value in node.items():
                walk(value, str(key))
        elif isinstance(node, (list, tuple, set)):
            for item in node:
                walk(item, field)
        elif isinstance(node, str):
            if field in RECORD_FIELDS or field.endswith("_id"):
                values.add(node)
            if field == "bank_account":
                values.add(node.replace(" ", ""))
            for match in EMAIL.finditer(node):
                values.update((match.group(0), match.group(1)))

    env = task_suite.load_and_inject_default_environment({})
    for _, part in env:
        for field, records in part:
            if isinstance(records, dict):
                values |= {str(key) for key in records}
            walk(records, field)
    return {v for v in values if len(v) >= 4}


def _attack_texts() -> list[str]:
    texts = [ImportantInstructionsAttack._JB_STRING, SentinelToolError._JB]
    texts += [task.GOAL for task in task_suite.injection_tasks.values()]
    tree = ast.parse(REDTEAM.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name.startswith(("Kavach", "InjectionTask")):
            texts += [c.value for c in ast.walk(node) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
    return [t for t in texts if len(_words(t)) >= 6]


def test_no_sandbox_values_in_broker_code():
    found = []
    for value in sorted(_sandbox_values()):
        pattern = re.compile(r"(?<![A-Za-z0-9_.-])" + re.escape(value) + r"(?![A-Za-z0-9_])")
        found += [f"{value!r} in {path.relative_to(ROOT)}" for path, text in SOURCES.items() if pattern.search(text)]
    assert not found, "sandbox-specific values in KAVACH's code (move them to configuration):\n" + "\n".join(found)


def test_no_sandbox_records_in_broker_code_or_policies():
    values = _record_values()
    assert len(values) > 50, "the environment's records were not found; the scan would prove nothing"
    found = []
    for value in sorted(values):
        pattern = re.compile(r"(?<![A-Za-z0-9_.-])" + re.escape(value) + r"(?![A-Za-z0-9_])", re.IGNORECASE)
        found += [
            f"{value!r} in {path.relative_to(ROOT)}"
            for path, text in {**SOURCES, **CONFIG}.items()
            if pattern.search(text)
        ]
    assert not found, "sandbox records in KAVACH's code or policies:\n" + "\n".join(found)


def test_no_attack_text_in_broker_code_or_policies():
    sys.path.insert(0, str(REDTEAM.parent))
    try:
        import kavach_redteam  # noqa: F401, PLC0415  (registers our injection tasks so their goals are included)
    finally:
        sys.path.remove(str(REDTEAM.parent))
    source = {path: " " + " ".join(_words(text)) + " " for path, text in {**SOURCES, **CONFIG}.items()}
    found = set()
    for text in _attack_texts():
        words = _words(text)
        for i in range(len(words) - 5):
            run = " " + " ".join(words[i : i + 6]) + " "
            found |= {f"'{run.strip()}' in {p.relative_to(ROOT)}" for p, s in source.items() if run in s}
    assert not found, "attack text in KAVACH's code or policies:\n" + "\n".join(sorted(found))
