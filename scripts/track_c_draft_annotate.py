#!/usr/bin/env python3
"""Track C draft annotation step: nim_draft variants, kept OUT of the
draft (round 197).

The Track C draft flow is manual: the operator writes the submission
draft markdown by hand against docs/track-c-report-standard-v1.md
(v2). This helper is the smallest integration point for the r196
variant authoring tool (scripts/nim_draft.py): it runs nim_draft for
ONE confirmed finding and, only on explicit opt-in, writes the
phrasing variants to a SEPARATE annotation file next to the draft
(<draft>.variants.md) for human review.

Hard rules, inherited from the F6 contract and the v2 standard:
- ANNOTATION-ONLY, DEFAULT OFF. Without --nim-draft (or the offline
  --mock-response test hook) this tool makes no network call: it
  prints nim_draft's dry-run prompt and writes nothing. The draft
  file is never opened for writing in any mode — its sha256 is
  checked before and after, and a change is a hard error.
- Variants never enter the report body automatically. The
  annotation file says so, and the pre-submit checklist (item 13)
  requires a human to have reviewed and discarded the annotation
  before any report leaves.
- Variants are scanned against the v2 banned-phrase list and the
  no-AI-self-reference rule; hits are flagged as warnings in the
  annotation so a careless copy-paste is caught before review, not
  after submission.

Usage:
  track_c_draft_annotate.py --draft draft.md --finding-file f.json
      # dry-run: print the prompt, write nothing, draft untouched
  track_c_draft_annotate.py --draft draft.md --finding-file f.json \
      --nim-draft
      # live: write draft.md.variants.md for human review
"""
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from freeze_gate import freeze_gate as _freeze_gate
_freeze_gate('track_c_draft_annotate.py')  # r324 emergency-stop freeze

import argparse
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NIM_DRAFT = os.path.join(HERE, "nim_draft.py")

# docs/track-c-report-standard-v1.md (v2) banned phrases + the
# no-AI-self-reference rule, checked mechanically on variants.
BANNED_PHRASES = [
    "it is important to note", "in conclusion", "additionally",
    "furthermore", "delve", "robust", "seamless", "cutting-edge",
    "plays a crucial role", "a wide range of", "various",
    "significantly", "in today's", "delve into", "leverage",
    "utilize", "in order to",
]
AI_MENTIONS = [" ai ", " ai.", " ai,", "artificial intelligence",
               "language model", "chatbot", "automated tool"]


class AnnotateError(Exception):
    pass


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_variant(variant):
    """v2 warnings for one variant: banned phrases / AI mentions."""
    text = " ".join(str(variant.get(k) or "")
                    for k in ("title", "summary", "impact"))
    low = f" {text.lower()} "
    warnings = [f"banned phrase: {p!r}" for p in BANNED_PHRASES
                if p in low]
    warnings += [f"AI self-reference: {m.strip()!r}"
                 for m in AI_MENTIONS if m in low]
    return warnings


def render_annotation(draft_name, result):
    lines = [
        "# Variant annotations — NOT part of the report",
        "",
        f"Draft: `{draft_name}` (unchanged by this tool; verify with "
        "the pre-submit checklist).",
        "",
        "These phrasing variants are advisory only. Do NOT paste them "
        "into the submission report as-is: the Track C v2 standard "
        "bans AI/model/tool mention, banned phrases, and unpinned "
        "claims. Pick or merge wording by hand, re-pin every factual "
        "sentence, then delete this file. Checklist item 13 requires "
        "this annotation to be reviewed and discarded before submit.",
        "",
    ]
    for i, v in enumerate(result["variants"], 1):
        lines += [f"## Variant {i}", "",
                  f"**Title:** {v['title']}", "",
                  f"**Summary:** {v['summary']}", ""]
        if v.get("impact"):
            lines += [f"**Impact:** {v['impact']}", ""]
        warnings = scan_variant(v)
        if warnings:
            lines += ["Warnings (v2 standard): "
                      + "; ".join(warnings), ""]
    return "\n".join(lines)


def _run_nim_draft(args):
    cmd = [sys.executable, NIM_DRAFT, "draft",
           "--finding-file", args.finding_file,
           "--variants", str(args.variants)]
    if args.max_tokens is not None:
        cmd += ["--max-tokens", str(args.max_tokens)]
    if args.mock_response:
        cmd += ["--mock-response", args.mock_response]
    elif args.nim_draft:
        cmd += ["--nim-draft"]
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          timeout=960)
    if proc.returncode != 0:
        raise AnnotateError(
            f"nim_draft failed (exit {proc.returncode}): "
            f"{(proc.stderr or proc.stdout or '')[:1000]}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise AnnotateError(
            f"nim_draft output is not JSON: {proc.stdout[:200]!r}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="track_c_draft_annotate.py")
    ap.add_argument("--draft", required=True,
                    help="Track C draft markdown (never modified)")
    ap.add_argument("--finding-file", required=True,
                    help="JSON: title, severity, description, evidence?")
    ap.add_argument("--variants", type=int, default=3)
    ap.add_argument("--max-tokens", type=int, default=None,
                    help="passed to nim_draft; default is nim_draft's "
                         "own (reasoning models need headroom)")
    ap.add_argument("--annotation-out", default=None,
                    help="default: <draft>.variants.md")
    ap.add_argument("--nim-draft", action="store_true",
                    help="actually call the model. Without this flag "
                         "(default OFF) only the prompt is printed "
                         "and nothing is written.")
    ap.add_argument("--mock-response", default=None,
                    help="canned helper JSON reply file (offline tests)")
    args = ap.parse_args(argv)

    draft = os.path.expanduser(args.draft)
    annotation = os.path.expanduser(
        args.annotation_out or draft + ".variants.md")
    try:
        if not os.path.isfile(draft):
            raise AnnotateError(f"draft not found: {draft}")
        if os.path.realpath(annotation) == os.path.realpath(draft):
            raise AnnotateError(
                "annotation path must differ from the draft path; "
                "variants never go into the report body")
        before = _sha256(draft)
        result = _run_nim_draft(args)
        if result.get("dry_run"):
            print(json.dumps({
                "dry_run": True,
                "annotation_only": True,
                "note": "default OFF: no model call, nothing "
                        "written, draft untouched. Re-run with "
                        "--nim-draft to write the annotation file.",
                "draft": draft,
                "draft_sha256": before,
                "prompt": result.get("prompt"),
            }, indent=1, ensure_ascii=False))
            return 0
        text = render_annotation(os.path.basename(draft), result)
        with open(annotation, "w") as f:
            f.write(text)
        after = _sha256(draft)
        if after != before:
            raise AnnotateError(
                "draft changed during annotation — refusing to "
                "report success; inspect the draft before use")
        print(json.dumps({
            "annotation_only": True,
            "annotation_file": annotation,
            "variants": len(result["variants"]),
            "warnings": [scan_variant(v)
                         for v in result["variants"]],
            "draft": draft,
            "draft_sha256": before,
            "draft_unchanged": True,
            "note": "review or discard the annotation before "
                    "submit (checklist item 13); never paste "
                    "variants into the report as-is",
        }, indent=1, ensure_ascii=False))
        return 0
    except AnnotateError as e:
        print(json.dumps({"error": str(e), "annotation_only": True},
                         indent=1), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
