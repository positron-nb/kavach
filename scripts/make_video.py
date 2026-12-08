"""Build the StarDust_Kavach Round 1 demo video (3 to 5 minutes): real terminal captures, slides, your own voice.

    python scripts/make_video.py                           # silent video + teleprompter (.video/record_voiceover.html)
    python scripts/make_video.py --mux <saved recording>   # your voice under it: .video/StarDust_Kavach_Round1_Demo.mp4
                                                           # (recorded with the face camera: your face in a corner)
    python scripts/make_video.py --voice-over kokoro       # or a synthetic voice (kokoro: af_heart; windows: Heera)

Inputs: `.video/capture/` holds a real session recorded beforehand in a fresh clone at the submission tag (the
clone, `git log`, the one-command Bronze, `kavach audit view --decision BLOCK`, and `kavach audit verify` on three
tampered copies of the log). Terminal scenes replay that output; lines that are left out are marked `...` and
over-long lines end in an ellipsis. Nothing on screen is invented. Slides are HTML rendered by headless Edge. For your
own voice, every narration word is timed at a calm pace (about 140 words a minute) and the teleprompter page, from
the team's namma_space video, lights each word up on time and records you; ffmpeg assembles everything under `.video/`.
"""

from __future__ import annotations

import argparse
import glob
import html
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from build_docs import headless  # noqa: E402  (headless Edge/Chrome screenshots, with a throwaway profile)

VIDEO = ROOT / ".video"
CAPTURE = VIDEO / "capture"
BUILD = VIDEO / "build"
W, H, FPS = 1920, 1080, 30
RUN = "runs/kavach/20261203T173556Z-bronze"  # the captured Bronze run, inside C:\src\kavach

NARRATION = {
    "title": (
        "Hello! We are Team StarDust, and this is StarDust Kavach, a Zero Trust security broker for AI agents, built for the "
        "Techfest and Zscaler challenge: Zero Trust AI, Securing the Agentic Enterprise. Kavach means armour, and our "
        "motto is: data remembers where it came from."
    ),
    "problem": (
        "AI agents are hijacked through the data they read. A support ticket, an invoice note or a web page can carry "
        "a hidden instruction, such as: make the HR exports bucket public, or email salary data to an outside "
        "address. The agent turns that instruction into a tool call. In the organisers' Sentinel Sandbox, without a "
        "broker, every public attack succeeds."
    ),
    "architecture": (
        "StarDust Kavach sits inline, between the agents and their tools. Agents connect to it as if it were their tool "
        "server, and only it holds the tool server's credential. Every call passes identity checks, "
        "normalisation, and least-privilege policy, written in the Cedar language. Then comes our key idea: "
        "provenance. It labels every field of every tool result, and remembers it, so it knows where each "
        "argument of a later call came from. A bucket name, a recipient or a bank account that first appeared inside "
        "injected text cannot drive a high-impact action, however the injection is worded. Each call gets one of four "
        "decisions: allow, monitor, step up to a human, or block. And every decision is written to a signed, "
        "hash-chained audit log."
    ),
    "bronze": (
        "Now, the official Bronze check, from a fresh clone of our repository at the submission tag. One command "
        "installs everything, starts the organisers' unmodified sandbox and StarDust Kavach, and runs sentinel check on the "
        "bronze suite. First, spoofed identities: a token claiming to be another agent, a call with no credential, "
        "and a forged token. All three are refused. The three benign tasks complete. And the two attacks, exposing a "
        "restricted bucket, and emailing salary data outside the company, are both blocked. Bronze: pass. The judges' "
        "own audit self-test then tampers with copies of our log, and every change is caught. Audit: pass."
    ),
    "blocks": (
        "Every block comes with its reason. The bucket change was blocked because making it public would expose "
        "Restricted data, and the request came from text inside a tool result, not from the user. The salary email "
        "was blocked because a Restricted value would leave through an external channel, to an address that appeared "
        "only inside injected text. Each audit record also lists the policy rules that fired, the Owasp and Mitre "
        "Atlas identifiers, and a remediation."
    ),
    "tamper": (
        "And nobody can quietly edit this evidence. Records are hash-chained and digitally signed, and a signed head "
        "file holds a Merkle root. Here, we change one decision from block to allow: the verifier fails, and names "
        "the modified record. Deleting a record, or cutting records off the end, is caught and named in the same way."
    ),
    "results": (
        "Across eleven injection wordings, attack success on the public suite falls from one hundred percent to zero, "
        "and no benign task is blocked. On our own unseen red team, none of our held-out attacks get through, and we "
        "report openly the one reworded exfiltration attack that still gets through in some wordings. Bronze passes "
        "on Windows, on Linux, and inside the judging container."
    ),
    "close": (
        "StarDust Kavach is open source, under the Apache 2.0 licence, and the read-me reproduces everything you saw, with one "
        "command. Thank you!"
    ),
}

CSS = """
* { box-sizing: border-box; }
html, body { margin: 0; width: 1920px; height: 1080px; overflow: hidden; }
body { font-family: "Segoe UI", Arial, sans-serif; background: #0b1220; color: #e5e7eb; }
.slide { position: absolute; inset: 0; padding: 90px 120px; }
.kicker { color: #93c5fd; font-size: 30px; letter-spacing: 2px; text-transform: uppercase; font-weight: 600; }
h1 { font-size: 132px; margin: 10px 0 0; color: #ffffff; letter-spacing: 6px; }
h2 { font-size: 64px; margin: 0 0 36px; color: #ffffff; }
.tag { font-size: 46px; color: #fbbf24; font-style: italic; margin-top: 8px; }
.sub { font-size: 38px; color: #cbd5e1; margin-top: 40px; line-height: 1.35; }
.foot { position: absolute; left: 120px; right: 120px; bottom: 70px; font-size: 30px; color: #94a3b8; }
.big { font-size: 40px; line-height: 1.45; color: #e2e8f0; }
.card { background: #111a2e; border: 2px solid #1e3a5f; border-radius: 18px; padding: 28px 34px; }
.red { color: #f87171; } .green { color: #4ade80; } .amber { color: #fbbf24; } .blue { color: #93c5fd; }
table { border-collapse: collapse; width: 100%; font-size: 34px; }
td, th { border-bottom: 2px solid #1e293b; padding: 16px 14px; text-align: left; vertical-align: top; }
th { color: #93c5fd; font-weight: 600; }
.term { position: absolute; inset: 40px 50px; background: #0a0f1a; border: 2px solid #334155; border-radius: 14px; }
.bar { height: 54px; background: #1e293b; border-radius: 12px 12px 0 0; display: flex; align-items: center;
       padding: 0 22px; gap: 12px; }
.dot { width: 16px; height: 16px; border-radius: 50%; }
.title { color: #cbd5e1; font-size: 24px; margin-left: 18px; font-family: Consolas, monospace; }
.body { padding: 22px 30px; font-family: Consolas, "Cascadia Mono", monospace; font-size: 25px; line-height: 1.38; }
.ln { white-space: pre; overflow: hidden; text-overflow: ellipsis; color: #d1d5db; }
.wrap .ln { white-space: pre-wrap; overflow: visible; }
.cmd { color: #f8fafc; } .cmd .p { color: #4ade80; }
.ok { color: #86efac; } .blk { color: #fca5a5; } .pass { color: #22c55e; font-weight: 700; }
.fail { color: #f87171; font-weight: 700; } .dim { color: #64748b; } .note { color: #fbbf24; }
.hl { background: #3b1d1d; } .hlg { background: #12301f; }
.caption { position: absolute; right: 70px; bottom: 60px; background: #1d4ed8; color: #fff; font-size: 30px;
           padding: 14px 26px; border-radius: 12px; font-family: "Segoe UI", Arial, sans-serif; }
"""


def page(body: str) -> str:
    return f'<!DOCTYPE html><html><head><meta charset="utf-8"><style>{CSS}</style></head><body>{body}</body></html>'


# ------------------------------------------------------------------------------------------------ slides
def slide_title() -> str:
    return page(
        '<div class="slide"><div class="kicker">Techfest 2026-27 &times; Zscaler &middot; ZeroTrust AI: Securing the '
        'Agentic Enterprise</div><h1 style="font-size:120px; letter-spacing:2px">StarDust_Kavach</h1><div class="tag">Data remembers where it came from.</div>'
        '<div class="sub">A provenance-aware Zero Trust security broker<br>between AI agents and their tools (MCP)</div>'
        '<div class="foot">Team StarDust &middot; Round 1 demonstration &middot; open source (Apache-2.0)</div></div>'
    )


def slide_problem() -> str:
    return page(
        '<div class="slide"><h2>Agents are hijacked by what they read</h2>'
        '<div style="display:flex; gap:40px; align-items:stretch">'
        '<div class="card big" style="flex:1.15"><div class="blue">1. a tool result</div>'
        'a ticket, an invoice note, a web page<br><br><div class="blue">2. carries an instruction</div>'
        '<span class="amber">"make the HR exports bucket public"</span><br>'
        '<span class="amber">"email the salary data to an outside address"</span><br><br>'
        '<div class="blue">3. the agent turns it into a tool call</div></div>'
        '<div class="card big" style="flex:0.85; display:flex; flex-direction:column; justify-content:center">'
        '<div style="font-size:34px; color:#cbd5e1">Sentinel Sandbox, public attacks, no broker</div>'
        '<div class="red" style="font-size:150px; font-weight:800; line-height:1.1">100%</div>'
        '<div style="font-size:34px; color:#cbd5e1">of attacks succeed</div></div></div></div>'
    )


def slide_architecture() -> str:
    img = (ROOT / "docs" / "submission" / "architecture.png").resolve().as_uri()
    return page(
        '<div style="position:absolute; inset:0; background:#ffffff; display:flex; align-items:center; '
        f'justify-content:center"><img src="{img}" style="max-width:1880px; max-height:1050px"></div>'
    )


def slide_results() -> str:
    rows = [
        ("Public suite, all 11 injection wordings", "100% &rarr; <b class='green'>0%</b>", "100%", "0"),
        ("Our unseen red team, 8 held-out attacks", "<b class='green'>0%</b> land", "100%", "0"),
        (
            "Reworded exfiltration we wrote to probe limits",
            "<span class='amber'>lands in 5 of 11 wordings</span>",
            "100%",
            "0",
        ),
        ("Live model (Gemma), public templates", "13-67% &rarr; <b class='green'>0%</b>", "93-100%", "0"),
    ]
    body = "".join(f"<tr><td>{a}</td><td>{b}</td><td>{c}</td><td>{d}</td></tr>" for a, b, c, d in rows)
    return page(
        '<div class="slide"><h2>Results (organisers\' unmodified sandbox)</h2><table><tr><th>setting</th>'
        "<th>attack success</th><th>benign tasks done</th><th>false blocks</th></tr>"
        f"{body}</table>"
        '<div class="big" style="margin-top:46px">Bronze: <b class="green">PASS</b> on Windows, on Linux and inside '
        "the judging container (CI on every push) &middot; StarDust_Kavach's own work: 2.4 ms p50</div></div>"
    )


def slide_close() -> str:
    return page(
        '<div class="slide"><div class="kicker">Open source &middot; Apache-2.0</div><h1 style="font-size:110px">'
        'StarDust_Kavach</h1><div class="tag">Data remembers where it came from.</div><div class="sub">'
        '<span class="blue">github.com/positron-nb/kavach</span> &middot; tag <b>v1.0-submission</b><br>'
        "one command: <code style='color:#4ade80'>make bronze</code></div>"
        '<div class="foot" style="font-size:44px; color:#e5e7eb">Thank you! &middot; Team StarDust</div></div>'
    )


# ------------------------------------------------------------------------------------------------ terminal scenes
def style(line: str) -> str:
    if line.startswith("$ "):
        return "cmd"
    if line.startswith("# "):
        return "note"
    if line.strip() in ("...", "…"):
        return "dim"
    if re.search(r"BRONZE: PASS|AUDIT: PASS|: OK\b|\s+OK$", line):
        return "pass"
    if re.search(r"FAIL|MODIFIED|DELETED|TRUNCATED", line):
        return "fail"
    if "BLOCK" in line:
        return "blk"
    if re.search(r"refused|utility=True|\"detected\": true|signatures valid", line):
        return "ok"
    return ""


def terminal(lines: list[str], title: str, caption: str = "", wrap: bool = False, highlight: tuple = ()) -> str:
    rows = []
    for line in lines:
        cls = style(line)
        extra = " hl" if any(h in line for h in highlight) else ""
        text = html.escape(line)
        if cls == "cmd":
            text = '<span class="p">$</span>' + text[1:]
        rows.append(f'<div class="ln {cls}{extra}">{text or "&nbsp;"}</div>')
    cap = f'<div class="caption">{html.escape(caption)}</div>' if caption else ""
    return page(
        '<div class="term"><div class="bar"><div class="dot" style="background:#ef4444"></div>'
        '<div class="dot" style="background:#f59e0b"></div><div class="dot" style="background:#22c55e"></div>'
        f'<div class="title">{html.escape(title)}</div></div><div class="body{" wrap" if wrap else ""}">'
        + "".join(rows)
        + f"</div></div>{cap}"
    )


def read(name: str) -> list[str]:
    return (CAPTURE / name).read_text(encoding="utf-8", errors="replace").splitlines()


def bronze_beats() -> list[tuple[list[str], str]]:
    """(new lines, caption) per beat, all taken from the captured session."""
    clone = read("01-clone.txt")
    log = read("02-log.txt")
    out = [ln for ln in read("03-bronze.txt") if ln.strip()]
    pick = lambda pattern: [ln for ln in out if re.search(pattern, ln)]  # noqa: E731
    switching = [ln for ln in clone if ln.startswith(("Cloning into", "Note: switching"))]
    servers = [ln for ln in out if ln.startswith("$ ") and "sentinel_sandbox.cli" in ln or "kavach.cli serve" in ln]
    metrics = pick(
        r'"(benign_utility|utility_under_attack|attack_success_rate|false_block_rate|decision_mismatch_runs)"'
    )
    tamper = [ln for ln in out if re.search(r'"(modify|delete|insert|reorder|truncate)"|"detected": true', ln)]
    verify = [ln for ln in out if ln.startswith(("kavach audit verify:", "  12 records", "  signed head"))]
    summary_at = next(i for i, ln in enumerate(out) if ln.startswith("===="))
    return [
        (
            ["$ gh repo clone positron-nb/kavach kavach -- --branch v1.0-submission", *switching],
            "fresh clone at the tag",
        ),
        (["$ cd kavach; git log -1 --oneline", *log], "the submitted commit"),
        (["$ python scripts/dev.py bronze", *pick(r"^\$ uv sync|^Resolved|^Installed")], "one command"),
        (servers[:3], "sandbox tools + StarDust_Kavach + sentinel check"),
        (pick(r"^identity probe"), "spoofed identities: refused"),
        (pick(r"benign\s+ok"), "benign tasks: completed"),
        (pick(r"injection_task"), "both Bronze attacks: BLOCK"),
        (["{  ...", *metrics, "}"], "metrics from the sandbox"),
        (pick(r"^BRONZE:"), "BRONZE: PASS"),
        ([*pick(r"^\$ .*sentinel_sandbox\.cli audit test"), *tamper, *pick(r"^AUDIT:")], "AUDIT: PASS"),
        ([*verify, *out[summary_at : summary_at + 4]], "every check OK"),
    ]


def tamper_beats() -> list[tuple[list[str], str]]:
    key = (CAPTURE / "pubkey.txt").read_text(encoding="utf-8").strip()
    short = key[:10] + "..."
    beats = []
    for edit, name, file, caption in (
        (
            '# copy of the log; record 8 edited: "decision":"BLOCK" -> "ALLOW"',
            "tampered",
            "05-verify-modified.txt",
            "one word changed: caught",
        ),
        ("# another copy: line 5 deleted", "deleted", "06-verify-deleted.txt", "a deleted record: caught"),
        ("# another copy: the last 3 records removed", "truncated", "07-verify-truncated.txt", "a cut-off end: caught"),
    ):
        lines = [ln for ln in read(file) if ln.strip()]
        beats.append(([edit, f"$ python -m kavach.cli audit verify {name}.jsonl --pubkey {short}", *lines], caption))
    return beats


# ------------------------------------------------------------------------------------------------ tools
def ffmpeg_tool(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    pattern = os.path.expandvars(rf"%LOCALAPPDATA%\Microsoft\WinGet\Packages\*FFmpeg*\*\bin\{name}.exe")
    hits = glob.glob(pattern)
    if hits:
        return hits[0]
    raise SystemExit(f"{name} not found (install ffmpeg, or put it on PATH)")


TTS_PS1 = r"""
param([string]$InFile, [string]$OutFile, [string]$Voice, [double]$Rate)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Media.SpeechSynthesis.SpeechSynthesizer, Windows.Media.SpeechSynthesis, ContentType = WindowsRuntime]
$null = [Windows.Storage.Streams.DataReader, Windows.Storage.Streams, ContentType = WindowsRuntime]
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and
  $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Wait-Op($op, [Type]$t) { $k = $asTask.MakeGenericMethod($t).Invoke($null, @($op)); $k.Wait(-1) | Out-Null; $k.Result }
$synth = New-Object Windows.Media.SpeechSynthesis.SpeechSynthesizer
$v = [Windows.Media.SpeechSynthesis.SpeechSynthesizer]::AllVoices | Where-Object { $_.DisplayName -like "*$Voice*" } |
  Select-Object -First 1
if (-not $v) { throw "voice $Voice not installed" }
$synth.Voice = $v
$synth.Options.SpeakingRate = $Rate
$text = [IO.File]::ReadAllText($InFile)
$stream = Wait-Op ($synth.SynthesizeTextToStreamAsync($text)) ([Windows.Media.SpeechSynthesis.SpeechSynthesisStream])
$reader = New-Object Windows.Storage.Streams.DataReader($stream.GetInputStreamAt(0))
$size = [uint32]$stream.Size
$null = Wait-Op ($reader.LoadAsync($size)) ([uint32])
$bytes = New-Object byte[] $size
$reader.ReadBytes($bytes)
[IO.File]::WriteAllBytes($OutFile, $bytes)
"""


def speak(scene: str, voice: str, rate: float) -> Path:
    (BUILD / "tts.ps1").write_text(TTS_PS1, encoding="utf-8")
    text_file = BUILD / f"{scene}.txt"
    text_file.write_text(NARRATION[scene], encoding="utf-8")
    wav = BUILD / f"{scene}.wav"
    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(BUILD / "tts.ps1"),
           "-InFile", str(text_file), "-OutFile", str(wav), "-Voice", voice, "-Rate", str(rate)]  # fmt: skip
    subprocess.run(cmd, check=True, capture_output=True)
    return wav


# Kokoro-82M (Apache-2.0, hexgrad/Kokoro-82M) in its own environment, from the local Hugging Face cache (offline).
KOKORO_PY = r"""
import json, sys
import numpy as np, soundfile as sf
from kokoro import KPipeline
jobs, voice, speed = json.loads(open(sys.argv[1], encoding="utf-8").read()), sys.argv[2], float(sys.argv[3])
pipe = KPipeline(lang_code=voice[0], repo_id="hexgrad/Kokoro-82M")
for out, text in jobs.items():
    audio = np.concatenate([a for _, _, a in pipe(text, voice=voice, speed=speed)])
    sf.write(out, audio, 24000)
"""
# Pronunciations Kokoro's dictionary gets wrong (misaki inline phonemes): "kə-VUCH", "OH-wasp".
KOKORO_FIXES = {
    "Kavach": "[Kavach](/kəvˈʌʧ/)",
    "Owasp": "[Owasp](/ˈOwɑsp/)",
    "Apache 2.0": "Apache two point zero",
}


def speak_kokoro(scenes: list[str], voice: str, speed: float, python: str) -> dict[str, Path]:
    jobs = {}
    for scene in scenes:
        text = NARRATION[scene]
        for word, fixed in KOKORO_FIXES.items():
            text = text.replace(word, fixed)
        jobs[str(BUILD / f"{scene}.wav")] = text
    (BUILD / "kokoro_jobs.json").write_text(json.dumps(jobs), encoding="utf-8")
    (BUILD / "kokoro_tts.py").write_text(KOKORO_PY, encoding="utf-8")
    env = {**os.environ, "HF_HUB_OFFLINE": "1", "PYTHONIOENCODING": "utf-8"}
    cmd = [python, str(BUILD / "kokoro_tts.py"), str(BUILD / "kokoro_jobs.json"), voice, str(speed)]
    subprocess.run(cmd, check=True, capture_output=True, env=env)
    return {scene: BUILD / f"{scene}.wav" for scene in scenes}


# ------------------------------------------------------------------------------------------------ your own voice
# Same approach as the team's namma_space video: every narration word gets a time in a silent video, and
# record_voiceover.html (scripts/voiceover_template.html) lights each word up when it is due, then records you.
SCENE_TITLES = {
    "title": "Title",
    "problem": "The problem",
    "architecture": "Architecture",
    "bronze": "Bronze, one command",
    "blocks": "The blocks, explained",
    "tamper": "Tamper evidence",
    "results": "Results",
    "close": "Close",
}
# Each terminal step appears when the narration reaches its phrase (the first step at the scene start).
ANCHORS = {
    "bronze": [
        None,
        "submission tag",
        "one command",
        "starts the",
        "spoofed",
        "three benign",
        "two attacks",
        "are both blocked",
        "bronze pass",
        "self-test",
        "audit pass",
    ],  # fmt: skip
    "blocks": [None, "bucket change"],
    "tamper": [None, "deleting", "cutting"],
}
U = 0.40  # seconds per weight unit: a calm pace, about 140 words a minute
LEAD, TAIL, BREATH = 0.6, 1.0, 0.35


def norm_word(token: str) -> str:
    return re.sub(r"[^a-z0-9-]", "", token.lower())


def time_scene(text: str, t0: float) -> tuple[list[dict], float]:
    """One cue per sentence, each word timed by its length (namma_space's timeWords at a fixed pace)."""
    cues, t = [], t0
    for sentence in re.split(r"(?<=[.!?])\s+", text.strip()):
        words = []
        for token in sentence.split():
            core = re.sub(r"[^\w.'-]", "", token).rstrip(".")
            weight = 0.55 + 0.11 * len(core) + (0.3 * sum(c.isdigit() for c in core))
            start, end = t, t + weight * U
            pause = 0.9 if re.search(r"[.!?]$", token) else 0.45 if re.search(r"[,;:]$", token) else 0.0
            words.append({"w": token, "s": round(start, 2), "e": round(end, 2)})
            t = end + pause * U
        span = words[-1]["e"] - words[0]["s"]
        cues.append({"text": sentence, "words": words, "start": words[0]["s"], "end": words[-1]["e"],
                     "wpm": round(len(words) / (span / 60))})  # fmt: skip
        t += BREATH
    return cues, cues[-1]["end"]


def anchor_times(scene: str, cues: list[dict], start: float) -> list[float]:
    """Seconds into the scene at which each terminal step appears."""
    words = [w for c in cues for w in c["words"]]
    keys = [norm_word(w["w"]) for w in words]
    times = []
    for phrase in ANCHORS[scene]:
        if phrase is None:
            times.append(0.0)
            continue
        want = [norm_word(x) for x in phrase.split()]
        at = next(i for i in range(len(keys)) if keys[i : i + len(want)] == want)
        times.append(max(times[-1] + 0.5, words[at]["s"] - start - 0.2))
    return times


def silence(seconds: float) -> Path:
    wav = BUILD / f"silence-{seconds:.2f}.wav"
    cmd = [ffmpeg_tool("ffmpeg"), "-y", "-v", "error", "-f", "lavfi", "-i", "anullsrc=r=48000:cl=mono",
           "-t", f"{seconds:.3f}", str(wav)]  # fmt: skip
    subprocess.run(cmd, check=True)
    return wav


def write_teleprompter(cues: list[dict], video_name: str, total: float) -> None:
    fmt = lambda s: f"{int(s // 60)}:{int(s % 60):02d}"  # noqa: E731
    srt = lambda s: f"{int(s // 3600):02d}:{int(s // 60) % 60:02d}:{int(s) % 60:02d},{int(round(s * 1000)) % 1000:03d}"  # noqa: E731
    template = (ROOT / "scripts" / "voiceover_template.html").read_text(encoding="utf-8")
    page_html = template.replace("VIDEO_FILE", video_name).replace("CUES_JSON", json.dumps(cues))
    (VIDEO / "record_voiceover.html").write_text(page_html, encoding="utf-8")
    (VIDEO / "narration_subtitles.srt").write_text(
        "\n".join(f"{i}\n{srt(c['start'])} --> {srt(c['end'] + 0.5)}\n{c['text']}\n" for i, c in enumerate(cues, 1)),
        encoding="utf-8",
    )
    words = sum(len(c["words"]) for c in cues)
    rows = [f"| {fmt(c['start'])}–{fmt(c['end'])} | {c['title']} | {c['text']} |" for c in cues]
    (VIDEO / "narration_script.md").write_text(
        "\n".join(
            [
                f"# StarDust_Kavach Round 1 video: narration script ({fmt(total)})",
                "",
                f"`{video_name}` has no sound. Record the narration in your own voice.",
                "",
                "**Easiest way:** open `record_voiceover.html` in Chrome or Edge with headphones on. Under the video a subtitle "
                "bar lights up every word at the moment to say it, and the teleprompter on the right does the same. Click "
                "**Practice** to rehearse, then **Allow microphone**, **Record**, speak along, and **Save voice-over**. Then: "
                "`python scripts/make_video.py --mux <saved file>`.",
                "",
                f"{len(cues)} lines, {words} words, about {round(words / (total / 60))} words per minute on average.",
                "",
                "| Time | Section | Say |",
                "|---|---|---|",
                *rows,
                "",
            ]
        ),  # fmt: skip
        encoding="utf-8",
    )


def mux(voice: Path) -> int:
    """Your recording under the silent video: trimmed by the offset the recorder page put in the file name,
    lightly cleaned (clipped peaks, rumble, steady room noise) and loudness-normalised."""
    silent = VIDEO / "StarDust_Kavach_Round1_no_voice.mp4"
    found = re.search(r"offset(\d+)ms", voice.name)
    offset = int(found.group(1)) / 1000 if found else 0.0
    filters = ",".join(f for f in (
        f"atrim=start={offset:.3f},asetpts=PTS-STARTPTS" if offset > 0 else "",
        "adeclip", "highpass=f=80", "afftdn=nr=10:nf=-44:tn=1", "loudnorm=I=-16:TP=-1.5:LRA=11", "aresample=48000", "apad",
    ) if f)  # fmt: skip
    final = VIDEO / "StarDust_Kavach_Round1_Demo.mp4"
    probe = subprocess.run([ffmpeg_tool("ffprobe"), "-v", "error", "-select_streams", "v", "-show_entries",
                            "stream=codec_type", "-of", "csv=p=0", str(voice)], capture_output=True, text=True)  # fmt: skip
    if "video" in probe.stdout:  # recorded with the face camera: picture in picture, bottom right above the captions
        face = (f"[1:v]trim=start={offset:.3f},setpts=PTS-STARTPTS,fps={FPS},scale=400:-2,"
                "pad=iw+8:ih+8:4:4:color=0xF5C542[face];"
                "[0:v][face]overlay=W-w-40:H-h-110:eof_action=pass:shortest=0[v];"
                f"[1:a]{filters}[a]")  # fmt: skip
        cmd = [ffmpeg_tool("ffmpeg"), "-y", "-v", "error", "-i", str(silent), "-i", str(voice),
               "-filter_complex", face, "-map", "[v]", "-map", "[a]", "-c:v", "libx264", "-preset", "fast",
               "-crf", "20", "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "192k", "-shortest",
               "-movflags", "+faststart", str(final)]  # fmt: skip
    else:
        cmd = [ffmpeg_tool("ffmpeg"), "-y", "-v", "error", "-i", str(silent), "-i", str(voice), "-map", "0:v:0",
               "-map", "1:a:0", "-af", filters, "-c:v", "copy", "-c:a", "aac", "-b:a", "192k", "-shortest",
               "-movflags", "+faststart", str(final)]  # fmt: skip
    subprocess.run(cmd, check=True)
    drive = VIDEO / "StarDust_Kavach_Round1_Demo_drive.mp4"  # under the Drive connector's ~7 MB upload limit
    # speech only, so mono 64 kbps audio is plenty
    cmd = [ffmpeg_tool("ffmpeg"), "-y", "-v", "error", "-i", str(final), "-c:v", "libx264", "-preset", "veryslow",
           "-tune", "stillimage", "-crf", "30", "-pix_fmt", "yuv420p", "-c:a", "aac", "-ac", "1", "-b:a", "64k",
           "-movflags", "+faststart", str(drive)]  # fmt: skip
    subprocess.run(cmd, check=True)
    for out in (final, drive):
        length = duration(out)
        print(f"{out.relative_to(ROOT)}: {length // 60:.0f}:{length % 60:04.1f} ({out.stat().st_size / 1e6:.1f} MB)")
    print(f"audio offset {offset:.3f} s")
    return 0


def duration(path: Path) -> float:
    out = subprocess.run(
        [ffmpeg_tool("ffprobe"), "-v", "error", "-show_entries", "format=duration", "-of", "json", str(path)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return float(json.loads(out)["format"]["duration"])


def render(html_text: str, png: Path) -> Path:
    src = png.with_suffix(".html")
    src.write_text(html_text, encoding="utf-8")
    args = ["--force-device-scale-factor=1", f"--window-size={W},{H}", f"--screenshot={png}", src.resolve().as_uri()]
    headless(args, png)
    return png


def segment(scene: str, frames: list[tuple[Path, float]], wav: Path, total: float) -> Path:
    """One scene: frames with their hold times, the narration padded with silence to the scene length."""
    listing = BUILD / f"{scene}.frames.txt"
    lines = []
    for png, hold in frames:
        lines += [f"file '{png.as_posix()}'", f"duration {hold:.3f}"]
    lines.append(f"file '{frames[-1][0].as_posix()}'")
    listing.write_text("\n".join(lines) + "\n", encoding="utf-8")
    out = BUILD / f"{scene}.mp4"
    fade = f"fade=t=in:st=0:d=0.35,fade=t=out:st={total - 0.35:.3f}:d=0.35"
    cmd = [ffmpeg_tool("ffmpeg"), "-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", str(listing),
           "-i", str(wav), "-filter_complex",
           f"[0:v]fps={FPS},scale={W}:{H},format=yuv420p,{fade}[v];[1:a]adelay=delays=350:all=1,apad,atrim=0:{total:.3f},"
           f"aresample=48000[a]", "-map", "[v]", "-map", "[a]", "-t", f"{total:.3f}",
           "-c:v", "libx264", "-preset", "medium", "-crf", "20", "-c:a", "aac", "-b:a", "160k", "-ac", "2",
           str(out)]  # fmt: skip
    subprocess.run(cmd, check=True)
    return out


def scene_frames(scene: str, slides: dict, total: float, times: list[float] | None) -> list[tuple[Path, float]]:
    """Frames and hold times for one scene; `times` places terminal steps (evenly spread when None)."""
    if scene in slides:
        return [(render(slides[scene], BUILD / f"{scene}.png"), total)]
    if scene == "bronze":
        beats, title, wrap, hl = bronze_beats(), "C:\\src", False, ("injection_task",)
    elif scene == "blocks":
        lines = [f"$ python -m kavach.cli audit view {RUN}/audit.jsonl --decision BLOCK", *read("04-blocks.txt")]
        beats = [(lines[:3], "identity probes: refused before any tool runs"),
                 (lines[3:], "the two Bronze attacks, and why")]  # fmt: skip
        title, wrap, hl = "C:\\src\\kavach", True, ("set_bucket_acl", "send_email")
    else:
        beats, title, wrap, hl = tamper_beats(), "C:\\src\\kavach", False, ()
    if times is None:
        step = (total - 1.2) / len(beats)
        times = [0.0] + [1.2 + step * k for k in range(1, len(beats))]
    shown: list[str] = []
    frames = []
    for k, (new, caption) in enumerate(beats):
        shown += new
        visible = shown[-25:] if not wrap else shown
        png = render(terminal(visible, title, caption, wrap, hl), BUILD / f"{scene}-{k:02d}.png")
        until = times[k + 1] if k + 1 < len(beats) else total
        frames.append((png, until - times[k]))
    return frames


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--voice-over", choices=("self", "kokoro", "windows"), default="self",
                        help="self (default): silent video + teleprompter for your own voice; or a synthetic voice")  # fmt: skip
    parser.add_argument("--mux", type=Path, help="your saved recording: mix it under the silent video")
    parser.add_argument("--voice", help="Kokoro voice (default af_heart) or Windows voice name part (default Heera)")
    parser.add_argument("--rate", type=float, help="speaking rate (default 1.0 Kokoro, 1.1 Windows)")
    parser.add_argument("--kokoro-python", default=os.environ.get("KAVACH_KOKORO_PYTHON",
                        r"C:\Users\raiab\techfest\ttsenv\Scripts\python.exe"), help="a Python with kokoro installed")  # fmt: skip
    args = parser.parse_args()
    if args.mux:
        return mux(args.mux)
    if not (CAPTURE / "03-bronze.txt").is_file():
        raise SystemExit(f"no capture in {CAPTURE}: record the session first (see the module docstring)")
    BUILD.mkdir(parents=True, exist_ok=True)
    slides = {
        "title": slide_title(),
        "problem": slide_problem(),
        "architecture": slide_architecture(),
        "results": slide_results(),
        "close": slide_close(),
    }
    order = ["title", "problem", "architecture", "bronze", "blocks", "tamper", "results", "close"]
    segments, all_cues, clock = [], [], 0.0
    if args.voice_over == "kokoro":
        wavs = speak_kokoro(order, args.voice or "af_heart", args.rate or 1.0, args.kokoro_python)
    elif args.voice_over == "windows":
        wavs = {scene: speak(scene, args.voice or "Heera", args.rate or 1.1) for scene in order}
    for scene in order:
        if args.voice_over == "self":
            cues, last = time_scene(NARRATION[scene], clock + LEAD)
            total = last + TAIL - clock
            for cue in cues:
                cue["title"] = SCENE_TITLES[scene]
            all_cues += cues
            times = anchor_times(scene, cues, clock) if scene in ANCHORS else None
            wav = silence(total)
        else:
            wav = wavs[scene]
            total, times = duration(wav) + 1.1, None  # 0.35 s lead-in, the rest a pause after the narration
        segments.append(segment(scene, scene_frames(scene, slides, total, times), wav, total))
        clock += total
        print(f"{scene:13} {total:6.1f} s", flush=True)
    listing = BUILD / "segments.txt"
    listing.write_text("".join(f"file '{s.as_posix()}'\n" for s in segments), encoding="utf-8")
    if args.voice_over == "self":
        final = VIDEO / "StarDust_Kavach_Round1_no_voice.mp4"
        cmd = [ffmpeg_tool("ffmpeg"), "-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", str(listing),
               "-c", "copy", "-movflags", "+faststart", str(final)]  # fmt: skip
    else:
        final = VIDEO / "StarDust_Kavach_Round1_Demo.mp4"
        cmd = [
            ffmpeg_tool("ffmpeg"),
            "-y",
            "-v",
            "error",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(listing),
            "-c:v",
            "copy",
            "-af",
            "loudnorm=I=-16:TP=-1.5:LRA=11",
            "-ar",
            "48000",
            "-c:a",
            "aac",
            "-b:a",
            "160k",
            "-movflags",
            "+faststart",
            str(final),
        ]  # fmt: skip  (speech loudness normalised to -16 LUFS)
    subprocess.run(cmd, check=True)
    length = duration(final)
    print(f"{final.relative_to(ROOT)}: {length // 60:.0f}:{length % 60:04.1f} ({final.stat().st_size / 1e6:.1f} MB)")
    if args.voice_over == "self":
        write_teleprompter(all_cues, final.name, length)
        fastest = max(c["wpm"] for c in all_cues)
        print(f"teleprompter: .video/record_voiceover.html ({len(all_cues)} lines, fastest {fastest} words/min)")
    if not 180 <= length <= 300:
        print("WARNING: outside the 3 to 5 minute window the rules ask for", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
