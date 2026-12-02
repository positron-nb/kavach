"""Prove that the vendored sentinel-sandbox/ is byte-identical to the organisers' release.

    python scripts/verify_sandbox.py                      # check sentinel-sandbox/ against the manifest
    python scripts/verify_sandbox.py --write --zip Z.zip  # regenerate the manifest from the official zip

The manifest (third_party/sentinel-sandbox-v1.1.sha256) lists the SHA-256 of every file in the official
sentinel-sandbox-v1.1.zip, in `sha256sum` format, so `sha256sum -c` works too. Files the sandbox creates at run
time (.venv/, .sentinel/, runs/, caches) are not in the release and are ignored. Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "third_party" / "sentinel-sandbox-v1.1.sha256"
OFFICIAL_ZIP_SHA256 = "e299ba1274ba67b390c01229b1f611b2cd9326716be25113c8c2f8baeaadddaa"


def write_manifest(zip_path: Path) -> None:
    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    if digest != OFFICIAL_ZIP_SHA256:
        sys.exit(f"{zip_path} has SHA-256 {digest}, not the official release {OFFICIAL_ZIP_SHA256}")
    lines = [f"# sentinel-sandbox-v1.1.zip sha256={digest}"]
    with zipfile.ZipFile(zip_path) as zf:
        for info in sorted(zf.infolist(), key=lambda i: i.filename):
            if not info.is_dir():
                lines.append(f"{hashlib.sha256(zf.read(info)).hexdigest()}  {info.filename}")
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {MANIFEST.relative_to(ROOT)} ({len(lines) - 1} files)")


def verify() -> int:
    bad = 0
    entries = [
        line.split("  ", 1) for line in MANIFEST.read_text(encoding="utf-8").splitlines() if line and line[0] != "#"
    ]
    for expected, rel in entries:
        path = ROOT / rel
        if not path.is_file():
            print(f"MISSING   {rel}")
            bad += 1
        elif hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            print(f"MODIFIED  {rel}")
            bad += 1
    print(f"{len(entries) - bad}/{len(entries)} files match the official sentinel-sandbox v1.1 release")
    return 1 if bad else 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true", help="regenerate the manifest from --zip")
    parser.add_argument("--zip", type=Path, help="path to the official sentinel-sandbox-v1.1.zip")
    args = parser.parse_args()
    if args.write:
        if args.zip is None:
            parser.error("--write needs --zip")
        write_manifest(args.zip)
        return
    sys.exit(verify())


if __name__ == "__main__":
    main()
