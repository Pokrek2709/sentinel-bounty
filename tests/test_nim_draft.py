#!/usr/bin/env python3
"""Offline unit tests for scripts/nim_draft.py (round 196).

No network: the model call is replaced by --mock-response files, and
the default-OFF dry-run is asserted to make no call at all.

Run: python3 -m unittest tests.test_nim_draft -v
     (from the repo root; or python3 tests/test_nim_draft.py)
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "scripts", "nim_draft.py")
sys.path.insert(0, os.path.join(REPO, "scripts"))
import nim_draft  # noqa: E402

FINDING = {
    "title": "Synthetic vault lets anyone drain the fee pot",
    "severity": "Medium",
    "description": "sweepFees() has no access control; any caller "
                   "receives the accumulated fees.",
    "evidence": "Vault.sol:42 sweepFees() external, no modifier",
}


def run_cli(*argv):
    return subprocess.run([sys.executable, SCRIPT, *argv],
                          capture_output=True, text=True, timeout=60)


class TestDefaults(unittest.TestCase):
    def test_default_max_tokens_leaves_reasoning_headroom(self):
        # r208 live smoke: minimax-m3.1-flash burned 1023 reasoning
        # tokens at the old 1024 default and returned no text
        # (finish_reason "length"). The default must stay well above
        # the reasoning spend plus the small variants JSON.
        self.assertGreaterEqual(nim_draft.DEFAULT_MAX_TOKENS, 4096)


class TestPromptAndValidation(unittest.TestCase):
    def test_prompt_carries_finding_and_no_invent_rule(self):
        prompt = nim_draft.build_prompt(FINDING, 3)
        self.assertIn(FINDING["title"], prompt)
        self.assertIn("Medium", prompt)
        self.assertIn("Do not invent", prompt)
        self.assertIn("3 alternative phrasings", prompt)

    def test_validate_variants_trims_and_caps(self):
        parsed = {"variants": [
            {"title": " A ", "summary": "s", "impact": "i"},
            {"title": "", "summary": "s", "impact": "i"},
            {"title": "B", "summary": "s2", "impact": ""},
            {"title": "C", "summary": "s3", "impact": "i3"},
        ]}
        out = nim_draft._validate_variants(parsed, 2)
        self.assertEqual([v["title"] for v in out], ["A", "B"])

    def test_validate_variants_rejects_empty(self):
        with self.assertRaises(nim_draft.NimDraftError):
            nim_draft._validate_variants({"variants": []}, 3)
        with self.assertRaises(nim_draft.NimDraftError):
            nim_draft._validate_variants({}, 3)

    def test_extract_json_rejects_garbage(self):
        with self.assertRaises(nim_draft.NimDraftError):
            nim_draft._extract_json("no json here")


class TestCli(unittest.TestCase):
    def _finding_file(self, tmp):
        path = os.path.join(tmp, "finding.json")
        with open(path, "w") as f:
            json.dump(FINDING, f)
        return path

    def test_default_off_is_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli("draft", "--finding-file",
                           self._finding_file(tmp))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["dry_run"])
        self.assertTrue(out["annotation_only"])
        self.assertIn(FINDING["title"], out["prompt"])

    def test_mock_response_round_trip(self):
        reply = {"text": json.dumps({"variants": [
            {"title": "Anyone can sweep the vault fees",
             "summary": "sweepFees() is permissionless.",
             "impact": "Accumulated fees can be stolen by anyone."},
        ]}), "usage": {"total_tokens": 123}}
        with tempfile.TemporaryDirectory() as tmp:
            mock = os.path.join(tmp, "mock.json")
            with open(mock, "w") as f:
                json.dump(reply, f)
            proc = run_cli("draft", "--finding-file",
                           self._finding_file(tmp),
                           "--mock-response", mock)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["variants"][0]["title"],
                         "Anyone can sweep the vault fees")
        self.assertEqual(out["tokens_total"], 123)
        self.assertTrue(out["annotation_only"])

    def test_missing_field_fails_exit_2(self):
        proc = run_cli("draft", "--title", "only a title")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("error", json.loads(proc.stderr))

    def test_bad_mock_reply_fails_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            mock = os.path.join(tmp, "mock.json")
            with open(mock, "w") as f:
                json.dump({"text": "sorry, no variants"}, f)
            proc = run_cli("draft", "--finding-file",
                           self._finding_file(tmp),
                           "--mock-response", mock)
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
