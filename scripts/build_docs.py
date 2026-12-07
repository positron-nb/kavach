"""Build the submission documents in docs/submission/ from their sources (no downloads, no internet).

    python scripts/build_docs.py                 # everything
    python scripts/build_docs.py diagram proposal evaluation bronze

* diagram:    docs/submission/architecture.svg  -> architecture.png (2x) and StarDust_Kavach_Architecture_Diagram.pdf
              (one A3 landscape page, so its smallest text prints at about 10 pt)
* proposal:   docs/PROPOSAL.md                  -> StarDust_Kavach_Technical_Proposal.pdf       (limit: 5 A4 pages)
* evaluation: docs/EVALUATION.md                -> StarDust_Kavach_Security_Evaluation_Report.pdf (limit: 5 A4 pages)
* supplementary: cover + THREAT_MODEL.md + ARCHITECTURE.md + FAIL_MODES.md + NO_HARDCODING.md
               -> StarDust_Kavach_Supplementary_Materials.pdf
* bronze:     docs/submission/bronze/BRONZE_EVIDENCE.md (written by scripts/bronze_evidence.py)
              -> StarDust_Kavach_Bronze_Milestone_Evidence.pdf

Markdown is rendered with markdown-it-py into HTML with print CSS (A4; body, tables and code at 11 pt, the
competition's minimum) and printed by headless Edge or Chrome with a throwaway profile. Every PDF built from
Markdown is checked: A4 pages, and no more than the page limit where the rules set one. Relative links become plain
text (a PDF has no repository around it).
"""

from __future__ import annotations

import argparse
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from markdown_it import MarkdownIt

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "submission"
A4 = (595.28, 841.89)  # points
PAGE_LIMIT = 5

CSS = """
@page { size: A4; margin: 15mm 15mm 14mm 15mm; }
html { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
body { font-family: "Segoe UI", "Helvetica Neue", Arial, sans-serif; font-size: 11pt; line-height: 1.3;
       color: #111827; margin: 0; }
h1 { font-size: 17pt; margin: 0 0 3pt; color: #0f172a; }
h2 { font-size: 13pt; margin: 9pt 0 3pt; color: #1e3a8a; border-bottom: 1px solid #cbd5e1; padding-bottom: 1pt;
     break-after: avoid; }
h3 { font-size: 11.5pt; margin: 7pt 0 2pt; color: #1e3a8a; break-after: avoid; }
p { margin: 0 0 4.5pt; }
ul, ol { margin: 0 0 4.5pt 15pt; padding: 0; }
li { margin: 0 0 1.5pt; }
table { border-collapse: collapse; width: 100%; margin: 3pt 0 6pt; font-size: 11pt; break-inside: auto; }
tr { break-inside: avoid; }
th, td { border: 1px solid #cbd5e1; padding: 1.5pt 4pt; vertical-align: top; text-align: left; }
th { background: #eef2ff; font-weight: 600; }
code { font-family: Consolas, "DejaVu Sans Mono", monospace; font-size: 11pt; background: #f1f5f9;
       padding: 0 1.5pt; border-radius: 2pt; }
pre { font-family: Consolas, "DejaVu Sans Mono", monospace; font-size: 11pt; background: #f8fafc;
      border: 1px solid #e2e8f0; padding: 4pt 6pt; white-space: pre-wrap; word-break: break-word; margin: 3pt 0 6pt; }
pre code { background: none; padding: 0; }
blockquote { margin: 3pt 0 6pt; padding: 2pt 8pt; border-left: 3pt solid #93c5fd; background: #f8fafc; }
hr { border: 0; border-top: 1px solid #cbd5e1; margin: 6pt 0; }
img { max-width: 100%; }
.byline { color: #374151; margin-bottom: 6pt; }
"""


def browser() -> str:
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ]
    for name in ("chromium", "chromium-browser", "google-chrome", "microsoft-edge", "msedge", "chrome"):
        found = shutil.which(name)
        if found:
            candidates.append(found)
    for path in candidates:
        if Path(path).is_file():
            return path
    raise SystemExit("needs Microsoft Edge, Chrome or Chromium to print PDFs")


def headless(args: list[str], output: Path) -> None:
    """Run the browser headless and wait until `output` exists and has stopped growing (on Windows the launcher can
    return before the browser process it started has written the file)."""
    output.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix="kavach-print-", ignore_cleanup_errors=True) as profile:
        cmd = [
            browser(),
            "--headless=new",
            "--disable-gpu",
            "--hide-scrollbars",
            "--no-first-run",
            "--no-default-browser-check",
            "--no-pdf-header-footer",
            f"--user-data-dir={profile}",
            *args,
        ]
        subprocess.run(cmd, check=False, timeout=180, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        last, stable, deadline = -1, 0, time.monotonic() + 90
        while time.monotonic() < deadline:
            size = output.stat().st_size if output.is_file() else -1
            stable = stable + 1 if size > 0 and size == last else 0
            if stable >= 3:
                break
            last = size
            time.sleep(0.5)
        time.sleep(1.0)  # let the browser exit before its profile directory is removed
    if not output.is_file() or output.stat().st_size == 0:
        raise SystemExit(f"the browser did not write {output}")


def print_pdf(page: Path, pdf: Path) -> None:
    headless([f"--print-to-pdf={pdf}", page.resolve().as_uri()], pdf)


def pdf_pages(pdf: Path) -> list[tuple[float, float]]:
    """Page sizes in points, read from the PDF's page objects (the browser writes them uncompressed)."""
    data = pdf.read_bytes()
    pages = re.findall(rb"/Type\s*/Page(?![a-zA-Z])", data)
    boxes = [(float(w), float(h)) for w, h in re.findall(rb"/MediaBox\s*\[\s*0\s+0\s+([\d.]+)\s+([\d.]+)\s*\]", data)]
    if len(pages) == 0:
        raise SystemExit(f"{pdf.name}: no pages found")
    return boxes[: len(pages)] if len(boxes) >= len(pages) else [A4] * len(pages)


def check(pdf: Path, limit: int | None) -> int:
    sizes = pdf_pages(pdf)
    count = len(sizes)
    not_a4 = [s for s in sizes if abs(s[0] - A4[0]) > 2 or abs(s[1] - A4[1]) > 2]
    status = "ok"
    if limit is not None and count > limit:
        status = f"TOO LONG (limit {limit})"
    if not_a4:
        status += f"; {len(not_a4)} page(s) not A4"
    print(f"{pdf.relative_to(ROOT)}: {count} page(s), {status}")
    return 0 if status == "ok" else 1


def markdown_html(source: Path, title: str) -> str:
    text = source.read_text(encoding="utf-8")

    def image(match: re.Match) -> str:  # relative images: raw <img> with an absolute file URI (markdown-it refuses
        # file: links, and the page is printed from a temporary directory)
        uri = (source.parent / match.group(2)).resolve().as_uri()
        return f'<img alt="{html.escape(match.group(1))}" src="{uri}">'

    text = re.sub(r"!\[([^\]]*)\]\((?!https?://|file:)([^)]+)\)", image, text)
    text = re.sub(r"(?<!!)\[([^\]]+)\]\((?!https?://|#|file:)[^)]+\)", r"\1", text)  # relative links: keep the words
    text = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
    body = MarkdownIt("commonmark", {"html": True}).enable("table").render(text)
    return (
        f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)}</title>'
        f"<style>{CSS}</style></head><body>{body}</body></html>"
    )


def build_markdown(source: Path, pdf_name: str, title: str, limit: int | None) -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="kavach-doc-") as tmp:
        page = Path(tmp) / "doc.html"
        page.write_text(markdown_html(source, title), encoding="utf-8")
        pdf = OUT / pdf_name
        print_pdf(page, pdf)
    return check(pdf, limit)


def build_diagram() -> int:
    svg = OUT / "architecture.svg"
    png = OUT / "architecture.png"
    args = ["--force-device-scale-factor=2", "--window-size=1400,900", f"--screenshot={png}", svg.resolve().as_uri()]
    headless(args, png)
    with tempfile.TemporaryDirectory(prefix="kavach-doc-") as tmp:
        page = Path(tmp) / "diagram.html"
        page.write_text(
            '<!DOCTYPE html><html><head><meta charset="utf-8"><style>@page { size: A3 landscape; margin: 8mm; }'
            "body { margin: 0; } svg { width: 100%; height: auto; }</style></head><body>"
            + svg.read_text(encoding="utf-8")
            + "</body></html>",
            encoding="utf-8",
        )
        pdf = OUT / "StarDust_Kavach_Architecture_Diagram.pdf"
        print_pdf(page, pdf)
    sizes = pdf_pages(pdf)
    print(f"{png.relative_to(ROOT)}: {png.stat().st_size // 1024} KB; {pdf.relative_to(ROOT)}: {len(sizes)} page(s)")
    return 0 if len(sizes) == 1 else 1


def build_supplementary() -> int:
    """One master PDF for supplementary material (the submission guidelines ask for a single organised document):
    the cover, the full threat model, the architecture (with the diagram instead of its Mermaid source), the
    fail-mode table and the no-hard-coding check, each part starting on a new page."""
    parts = [
        OUT / "supplementary_cover.md",
        ROOT / "docs" / "THREAT_MODEL.md",
        ROOT / "docs" / "ARCHITECTURE.md",
        ROOT / "docs" / "FAIL_MODES.md",
        ROOT / "docs" / "NO_HARDCODING.md",
    ]
    diagram = f'<img alt="StarDust_Kavach architecture" src="{(OUT / "architecture.png").resolve().as_uri()}">'
    texts = []
    for part in parts:
        text = part.read_text(encoding="utf-8")
        text = re.sub(r"```mermaid\n.*?```", diagram, text, flags=re.DOTALL)
        texts.append(text)
    combined = '\n\n<div style="break-before: page"></div>\n\n'.join(texts)
    with tempfile.TemporaryDirectory(prefix="kavach-doc-") as tmp:
        source = Path(tmp) / "supplementary.md"
        source.write_text(combined, encoding="utf-8")
        page = Path(tmp) / "doc.html"
        page.write_text(markdown_html(source, "StarDust_Kavach supplementary materials"), encoding="utf-8")
        pdf = OUT / "StarDust_Kavach_Supplementary_Materials.pdf"
        print_pdf(page, pdf)
    return check(pdf, None)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("targets", nargs="*", default=["diagram", "proposal", "evaluation", "supplementary", "bronze"])
    args = parser.parse_args()
    failures = 0
    for target in args.targets:
        if target == "diagram":
            failures += build_diagram()
        elif target == "proposal":
            failures += build_markdown(
                ROOT / "docs" / "PROPOSAL.md",
                "StarDust_Kavach_Technical_Proposal.pdf",
                "StarDust_Kavach technical proposal",
                PAGE_LIMIT,
            )
        elif target == "evaluation":
            failures += build_markdown(
                ROOT / "docs" / "EVALUATION.md",
                "StarDust_Kavach_Security_Evaluation_Report.pdf",
                "StarDust_Kavach security evaluation report",
                PAGE_LIMIT,
            )
        elif target == "supplementary":
            failures += build_supplementary()
        elif target == "bronze":
            source = OUT / "bronze" / "BRONZE_EVIDENCE.md"
            if not source.is_file():
                print("bronze: no evidence yet; run python scripts/bronze_evidence.py first")
                continue
            failures += build_markdown(
                source,
                "StarDust_Kavach_Bronze_Milestone_Evidence.pdf",
                "StarDust_Kavach Bronze milestone evidence",
                None,
            )
        else:
            raise SystemExit(f"unknown target {target}")
    return 1 if failures else 0


if __name__ == "__main__":
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    sys.exit(main())
