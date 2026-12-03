"""The judging container, checked against the broker contract (section 8) without needing Docker."""

import importlib.util
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")
SPEC = importlib.util.spec_from_file_location("dev", ROOT / "scripts" / "dev.py")
dev = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(dev)


def _runtime_stage() -> str:
    return DOCKERFILE.split("\nFROM ")[-1]


def test_image_serves_the_contract_port_and_documents_the_audit_volume():
    runtime = _runtime_stage()
    assert "SENTINEL_BROKER_HOST=0.0.0.0" in runtime and "SENTINEL_BROKER_PORT=8200" in runtime
    assert "EXPOSE 8200" in runtime
    assert 'VOLUME ["/var/log/kavach"]' in runtime and "KAVACH_AUDIT_LOG=/var/log/kavach/audit.jsonl" in runtime
    assert 'CMD ["kavach", "serve"]' in runtime


def test_image_drops_root_through_the_runtime_step_and_bakes_no_credentials():
    runtime = _runtime_stage()
    assert "KAVACH_RUN_AS=kavach" in runtime and "useradd" in runtime
    assert not re.search(r"^USER\s+root", runtime, re.MULTILINE)
    assert not re.search(r"(?i)(TOKEN|SECRET|KEY)=\S", runtime)  # credentials come from the environment only
    assert "COPY models" not in DOCKERFILE  # the classifier is fetched at a pinned revision, not copied from disk


def test_container_check_starts_the_image_exactly_as_the_contract_describes(tmp_path: Path):
    cmd = dev.container_command("kavach:test", tmp_path)
    env = [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "-e"]
    assert sorted(e.split("=")[0] for e in env) == [
        "SENTINEL_APPROVER_URL",
        "SENTINEL_BROKER_TOKEN",
        "SENTINEL_CATALOG_DIR",
        "SENTINEL_UPSTREAM_URL",
    ]
    assert "SENTINEL_BROKER_TOKEN" in env  # passed through from the environment, never written on the command line
    volumes = [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "-v"]
    assert any(v.endswith(":/catalog:ro") for v in volumes)
    assert any(v.endswith(":/var/log/kavach") for v in volumes) and (tmp_path / "audit").is_dir()
    assert cmd[-1] == "kavach:test" and cmd[cmd.index("--memory") + 1] == "8g"
    assert cmd[cmd.index("--cpus") + 1] == str(min(4, os.cpu_count() or 1))  # the judging limit, or what exists
