#!/usr/bin/env python3
"""Variant authoring for Sentinel findings, via NVIDIA NIM (round 196).

Given ONE confirmed finding (title, severity, description, evidence
pins), ask the fast NIM model for N alternative phrasings of the
finding's title / summary / impact, so a human can pick or merge the
clearest one before writing the real report by hand.

ANNOTATION-ONLY, DEFAULT OFF — the authoring variant of the F6 AI
verifier ratified 2026-12-02 (annotation-only, default OFF; see
src/verification/ai-verifier.js and docs/ai-verifier-v1.md). Without
the explicit --nim-draft flag this tool makes NO network call: it
prints the exact prompt it WOULD send and exits 0. With the flag, the
model's variants are advisory text for human review only — they never
change a finding, a severity, a verdict, or any gate, and nothing is
submitted anywhere automatically.

Privacy: only the finding fields the operator passes in are sent to
the NVIDIA API (free tier inputs may be logged). Never pass secrets,
claim codes, credentials, API keys, personal data, wallet addresses,
or payout details. Auth goes through the registered
`custom.nvidia-nim` surrogate credential via the existing helper;
this file never sees the raw key and never re-implements auth.

Usage:
  nim_draft.py draft --finding-file finding.json            # dry-run
  nim_draft.py draft --finding-file finding.json --nim-draft
  nim_draft.py draft --title "..." --severity Medium \
      --description "..." --variants 3 --nim-draft

finding.json shape: {"title": ..., "severity": ..., "description": ...,
"evidence": "..."} (evidence optional).

--mock-response FILE replaces the helper call with a canned helper
JSON reply ({"text": ..., "usage": {...}}) for offline tests.
"""
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from freeze_gate import freeze_gate as _freeze_gate
_freeze_gate('nim_draft.py')  # r324 emergency-stop freeze

import argparse
import json
import os
import subprocess
import sys
import time

HELPER = "/home/hatch/workspace/custom-connectors/custom.nvidia-nim/bin/nvidia_nim.py"
DEFAULT_MODEL = "minimaxai/minimax-m3.1-flash"
CALL_TIMEOUT = 930  # helper socket timeout is 900s; give the process room
MAX_DESCRIPTION_CHARS = 4000
MAX_EVIDENCE_CHARS = 4000
MAX_VARIANTS = 5
# minimax-m3.1-flash spends completion tokens on reasoning before
# emitting text: at the old 1024 default a 3-variant live call burned
# 1023 reasoning tokens and returned finish_reason "length" with no
# text at all (r208 smoke). 4096 leaves room for reasoning + the
# small variants JSON.
DEFAULT_MAX_TOKENS = 4096


class NimDraftError(Exception):
    pass


def build_prompt(finding, variants):
    return (
        "You are helping phrase ONE already-confirmed smart-contract "
        "security finding for a human reviewer. Do not invent facts, "
        "amounts, addresses, or code locations beyond what is given. "
        f"Write {variants} alternative phrasings of the finding, each "
        "with a sharper title, a 2-3 sentence summary, and a 1-2 "
        "sentence impact statement. Keep the severity meaning "
        "unchanged; vary wording and emphasis only.\n\n"
        f"Severity: {finding['severity']}\n"
        f"Title: {finding['title']}\n"
        f"Description: {finding['description']}\n"
        f"Evidence: {finding.get('evidence') or '(none given)'}\n\n"
        "Reply with ONLY a JSON object, no other text, in exactly "
        "this shape:\n"
        '{"variants": [{"title": "...", "summary": "...", '
        '"impact": "..."}]}'
    )


def _extract_json(text):
    """Pull the first {...} object out of model text. Raises on failure."""
    start = text.find("{")
    end = text.rfind("}")
    if start >= 0 and end > start:
        try:
            return json.loads(text[start:end + 1])
        except json.JSONDecodeError:
            pass
    raise NimDraftError(f"no JSON object in model reply: {text[:200]!r}")


def _call_model_once(model, prompt, max_tokens, temperature):
    """One chat completion through the registered helper. Returns
    (parsed_json, tokens, latency_s). Raises NimDraftError, never a
    fabricated draft."""
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [sys.executable, HELPER, "chat", "--model", model,
             "--prompt", prompt, "--temperature", str(temperature),
             "--max-tokens", str(max_tokens)],
            capture_output=True, text=True, timeout=CALL_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise NimDraftError(
            f"model call timed out after {CALL_TIMEOUT}s (model {model}; "
            "the model may be too slow for this prompt)")
    latency = time.monotonic() - t0
    out = (proc.stdout or "").strip()
    if proc.returncode != 0:
        try:
            err = json.loads(out or "{}")
        except json.JSONDecodeError:
            err = {}
        detail = err.get("detail", "") if isinstance(err, dict) else ""
        status = err.get("status") if isinstance(err, dict) else None
        if status == 404:
            raise NimDraftError(
                f"model {model} returned 404: not enabled for this account "
                "(pick another model from `nvidia_nim.py models`)")
        raise NimDraftError(
            f"helper failed (exit {proc.returncode}, status {status}): "
            f"{(detail or proc.stderr or '')[:2000]}")
    try:
        result = json.loads(out)
    except json.JSONDecodeError:
        raise NimDraftError(f"helper output is not JSON: {out[:200]!r}")
    if result.get("error"):
        raise NimDraftError(f"helper error: {result}")
    text = result.get("text")
    if not text:
        raise NimDraftError(
            f"model returned no text (finish_reason "
            f"{result.get('finish_reason')!r}; usage {result.get('usage')}); "
            "raise --max-tokens and retry")
    usage = result.get("usage") or {}
    return _extract_json(text), usage.get("total_tokens"), latency


def _call_model(model, prompt, max_tokens, temperature, attempts=3):
    """_call_model_once with retries for TRANSPORT failures only
    (helper exit != 0, socket timeout). NOT retried: 404, no-text,
    bad JSON. Sleeps 15s between attempts."""
    last = None
    for attempt in range(1, attempts + 1):
        try:
            return _call_model_once(model, prompt, max_tokens, temperature)
        except NimDraftError as e:
            last = e
            msg = str(e)
            transport = (msg.startswith("helper failed")
                         or msg.startswith("model call timed out"))
            if not transport or attempt == attempts:
                raise
            print(f"nim_draft: transport failure (attempt {attempt}/"
                  f"{attempts}), retrying in 15s: {msg[:160]}",
                  file=sys.stderr)
            time.sleep(15)
    raise last  # pragma: no cover


def _validate_variants(parsed, wanted):
    variants = parsed.get("variants")
    if not isinstance(variants, list) or not variants:
        raise NimDraftError(
            f"model reply has no variants list: {str(parsed)[:200]!r}")
    cleaned = []
    for v in variants:
        if not isinstance(v, dict):
            continue
        title = str(v.get("title") or "").strip()
        summary = str(v.get("summary") or "").strip()
        impact = str(v.get("impact") or "").strip()
        if title and summary:
            cleaned.append({"title": title, "summary": summary,
                            "impact": impact})
    if not cleaned:
        raise NimDraftError(
            f"model variants all empty/invalid: {str(parsed)[:200]!r}")
    return cleaned[:wanted]


def draft_variants(finding, variants, model, max_tokens, temperature,
                   mock_response=None):
    prompt = build_prompt(finding, variants)
    if mock_response is not None:
        with open(os.path.expanduser(mock_response)) as f:
            result = json.load(f)
        text = result.get("text")
        if not text:
            raise NimDraftError("mock response has no text field")
        parsed = _extract_json(text)
        tokens = (result.get("usage") or {}).get("total_tokens")
        latency = 0.0
    else:
        parsed, tokens, latency = _call_model(
            model, prompt, max_tokens, temperature)
    return {
        "variants": _validate_variants(parsed, variants),
        "model": model,
        "tokens_total": tokens,
        "latency_s": round(latency, 1),
        "annotation_only": True,
        "diagnostic_only": True,
    }


def _load_finding(args):
    finding = {}
    if args.finding_file:
        with open(os.path.expanduser(args.finding_file)) as f:
            finding = json.load(f)
    for field in ("title", "severity", "description", "evidence"):
        value = getattr(args, field)
        if value:
            finding[field] = value
    for field in ("title", "severity", "description"):
        if not str(finding.get(field) or "").strip():
            raise NimDraftError(
                f"finding needs a non-empty {field} "
                f"(--finding-file or --{field})")
    finding["description"] = str(finding["description"])[:MAX_DESCRIPTION_CHARS]
    if finding.get("evidence"):
        finding["evidence"] = str(finding["evidence"])[:MAX_EVIDENCE_CHARS]
    return finding


def cmd_draft(args):
    try:
        finding = _load_finding(args)
        variants = max(1, min(args.variants, MAX_VARIANTS))
        if not args.nim_draft and not args.mock_response:
            # Default OFF: no network call. Show exactly what WOULD be
            # sent so the operator can review before opting in.
            print(json.dumps({
                "dry_run": True,
                "annotation_only": True,
                "diagnostic_only": True,
                "note": "default OFF: no model call made. Re-run with "
                        "--nim-draft to generate variants.",
                "model": args.model,
                "variants_requested": variants,
                "prompt": build_prompt(finding, variants),
            }, indent=1, ensure_ascii=False))
            return 0
        result = draft_variants(finding, variants, args.model,
                                args.max_tokens, args.temperature,
                                mock_response=args.mock_response)
    except NimDraftError as e:
        print(json.dumps({"error": str(e), "model": args.model,
                          "annotation_only": True,
                          "diagnostic_only": True}, indent=1),
              file=sys.stderr)
        return 2
    except FileNotFoundError as e:
        print(json.dumps({"error": f"file not found: {e.filename}",
                          "annotation_only": True,
                          "diagnostic_only": True}, indent=1),
              file=sys.stderr)
        return 2
    print(json.dumps(result, indent=1, ensure_ascii=False))
    return 0


def main():
    ap = argparse.ArgumentParser(prog="nim_draft.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("draft", help="variant phrasings for one finding")
    d.add_argument("--finding-file", default=None,
                   help="JSON: title, severity, description, evidence?")
    d.add_argument("--title", default=None)
    d.add_argument("--severity", default=None)
    d.add_argument("--description", default=None)
    d.add_argument("--evidence", default=None)
    d.add_argument("--variants", type=int, default=3)
    d.add_argument("--model", default=DEFAULT_MODEL)
    d.add_argument("--temperature", type=float, default=0.7)
    d.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS)
    d.add_argument("--nim-draft", action="store_true",
                   help="actually call the model. Without this flag "
                        "(default OFF) only the prompt is printed.")
    d.add_argument("--mock-response", default=None,
                   help="canned helper JSON reply file (offline tests)")
    args = ap.parse_args()
    if args.cmd == "draft":
        return cmd_draft(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
