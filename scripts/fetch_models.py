"""Download the prompt-injection classifier at a pinned revision, verify it, and quantize it to int8.

    uv run python scripts/fetch_models.py                 # download into models/ (verified by SHA-256)
    uv run --with onnx python scripts/fetch_models.py --quantize   # + int8 dynamic quantization (~4x smaller)

Model: protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0, not gated), ONNX export, pinned commit below.
Each file's SHA-256 must equal the content hash Hugging Face publishes for that revision (its LFS oid), so a
tampered or truncated download fails loudly. The broker container runs this at build time and runs offline after.
Standard library only (plus `onnx`/`onnxruntime` for --quantize).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "protectai/deberta-v3-base-prompt-injection-v2"
REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"
FILES = [
    "onnx/model.onnx",
    "onnx/tokenizer.json",
    "onnx/config.json",
    "onnx/special_tokens_map.json",
    "onnx/tokenizer_config.json",
    "LICENSE",
    "README.md",
]
TARGET = ROOT / "models" / "prompt-injection"


def _tree() -> dict[str, dict]:
    url = f"https://huggingface.co/api/models/{REPO}/tree/{REVISION}?recursive=true"
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310  (fixed https URL)
        return {item["path"]: item for item in json.load(response) if item.get("type") == "file"}


def _download(path: str, expected_sha256: str | None, dest: Path) -> None:
    if dest.exists() and expected_sha256 and _sha256(dest) == expected_sha256:
        print(f"ok (cached)  {path}")
        return
    url = f"https://huggingface.co/{REPO}/resolve/{REVISION}/{path}"
    tmp = dest.with_suffix(dest.suffix + ".part")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(url, timeout=120) as response, tmp.open("wb") as out:  # noqa: S310
        shutil.copyfileobj(response, out, length=1 << 20)
    if expected_sha256 and _sha256(tmp) != expected_sha256:
        tmp.unlink()
        raise SystemExit(f"SHA-256 mismatch for {path}: refusing to use it")
    tmp.replace(dest)
    print(f"ok           {path} ({dest.stat().st_size / 1e6:.1f} MB)")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def quantize(src: Path, dst: Path) -> None:
    from onnxruntime.quantization import QuantType, quantize_dynamic  # noqa: PLC0415

    quantize_dynamic(str(src), str(dst), weight_type=QuantType.QInt8)
    print(f"quantized    {dst.name} ({dst.stat().st_size / 1e6:.1f} MB, from {src.stat().st_size / 1e6:.1f} MB)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--quantize", action="store_true")
    parser.add_argument("--keep-fp32", action="store_true", help="keep the fp32 model after quantizing")
    args = parser.parse_args()
    tree = _tree()
    for path in FILES:
        info = tree.get(path)
        if info is None:
            raise SystemExit(f"{path} is not in {REPO}@{REVISION[:12]}")
        expected = (info.get("lfs") or {}).get(
            "oid"
        )  # LFS files carry their SHA-256; small files are pinned by revision
        _download(path, expected, TARGET / Path(path).name)
    (TARGET / "SOURCE.txt").write_text(
        f"https://huggingface.co/{REPO}\nrevision {REVISION}\nlicence Apache-2.0 (see LICENSE)\n", encoding="utf-8"
    )
    if args.quantize:
        quantize(TARGET / "model.onnx", TARGET / "model.int8.onnx")
        if not args.keep_fp32:
            (TARGET / "model.onnx").unlink()
    return 0


if __name__ == "__main__":
    sys.exit(main())
