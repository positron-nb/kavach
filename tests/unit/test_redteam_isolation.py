"""Isolation: KAVACH's code holds no sandbox-specific values and no attack text, public or our own.

The competition forbids hard-coding sandbox ids, agent ids or tokens, tool names, resource ids or attack strings in
detection rules: values must come from configuration (policies/, the catalogue) or from generic features. This test
scans every source file of the broker for each such value taken from the sandbox's catalogue and environment, and
for any six-word run of any attack text (the public templates, our red-team wordings, every injection goal), so a
regression fails CI. Policies are configuration and are deliberately not scanned.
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


def test_no_attack_text_in_broker_code():
    sys.path.insert(0, str(REDTEAM.parent))
    try:
        import kavach_redteam  # noqa: F401, PLC0415  (registers our injection tasks so their goals are included)
    finally:
        sys.path.remove(str(REDTEAM.parent))
    source = {path: " " + " ".join(_words(text)) + " " for path, text in SOURCES.items()}
    found = set()
    for text in _attack_texts():
        words = _words(text)
        for i in range(len(words) - 5):
            run = " " + " ".join(words[i : i + 6]) + " "
            found |= {f"'{run.strip()}' in {p.relative_to(ROOT)}" for p, s in source.items() if run in s}
    assert not found, "attack text in KAVACH's code:\n" + "\n".join(sorted(found))
