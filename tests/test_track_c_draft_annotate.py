#!/usr/bin/env python3
"""Offline unit tests for scripts/track_c_draft_annotate.py (r197).

No network: the live path is exercised via --mock-response, and the
default-OFF dry-run is asserted to write nothing and leave the draft
byte-identical (sha256 before/after).

Run: python3 -m unittest tests.test_track_c_draft_annotate -v
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "scripts", "track_c_draft_annotate.py")
sys.path.insert(0, os.path.join(REPO, "scripts"))
import track_c_draft_annotate as annotate  # noqa: E402

DRAFT = "# Title\n\nMissing access control in `sweepFees()`.\n"
FINDING = {
    "title": "Synthetic vault lets anyone drain the fee pot",
    "severity": "Medium",
    "description": "sweepFees() has no access control.",
    "evidence": "Vault.sol:42",
}
MOCK = {"text": json.dumps({"variants": [
    {"title": "Missing access control on sweepFees() lets any "
              "caller withdraw protocol fees",
     "summary": "sweepFees() has no modifier. Any caller receives "
                "the accumulated fees.",
     "impact": "The fee pot can be emptied by anyone."},
    {"title": "Furthermore, a robust AI leverage play",
     "summary": "Banned phrases and an AI mention, on purpose.",
     "impact": ""},
]}), "usage": {"total_tokens": 42}}


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


class AnnotateCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.draft = os.path.join(self.dir, "draft.md")
        self.finding = os.path.join(self.dir, "finding.json")
        self.mock = os.path.join(self.dir, "mock.json")
        with open(self.draft, "w", newline="\n") as f:
            f.write(DRAFT)
        with open(self.finding, "w") as f:
            json.dump(FINDING, f)
        with open(self.mock, "w") as f:
            json.dump(MOCK, f)

    def run_cli(self, *argv):
        return subprocess.run(
            [sys.executable, SCRIPT, "--draft", self.draft,
             "--finding-file", self.finding, *argv],
            capture_output=True, text=True, timeout=60)

    def draft_sha(self):
        with open(self.draft, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()


class TestDefaultOff(AnnotateCase):
    def test_dry_run_writes_nothing_draft_byte_identical(self):
        before = self.draft_sha()
        proc = self.run_cli()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["dry_run"])
        self.assertIn(FINDING["title"], out["prompt"])
        self.assertEqual(self.draft_sha(), before)
        self.assertEqual(before, sha(DRAFT))
        self.assertFalse(os.path.exists(self.draft + ".variants.md"))


class TestMockLive(AnnotateCase):
    def test_annotation_separate_draft_byte_identical(self):
        before = self.draft_sha()
        proc = self.run_cli("--mock-response", self.mock)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["draft_unchanged"])
        self.assertEqual(out["variants"], 2)
        self.assertEqual(self.draft_sha(), before)
        ann = self.draft + ".variants.md"
        self.assertTrue(os.path.isfile(ann))
        with open(ann) as f:
            text = f.read()
        self.assertIn("NOT part of the report", text)
        self.assertIn("Checklist item 13", text)
        self.assertIn("Missing access control on sweepFees()", text)
        # variant 2 carries banned phrases + AI mention: flagged
        self.assertIn("banned phrase: 'furthermore'", text)
        self.assertIn("AI self-reference", text)
        self.assertEqual(out["warnings"][0], [])
        self.assertTrue(out["warnings"][1])

    def test_annotation_path_equal_to_draft_refused(self):
        proc = self.run_cli("--mock-response", self.mock,
                            "--annotation-out", self.draft)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(self.draft_sha(), sha(DRAFT))

    def test_missing_draft_exit_2(self):
        proc = subprocess.run(
            [sys.executable, SCRIPT, "--draft",
             os.path.join(self.dir, "nope.md"),
             "--finding-file", self.finding],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 2)


class TestMaxTokensPassthrough(AnnotateCase):
    def test_max_tokens_forwarded_to_nim_draft(self):
        # r208: the annotate helper must let the operator raise the
        # token budget (reasoning models exhaust small defaults);
        # without the flag nim_draft's own default applies.
        import argparse
        from unittest import mock
        seen = {}

        def fake_run(cmd, **kw):
            seen["cmd"] = cmd
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"dry_run": True}),
                stderr="")

        base = dict(finding_file=self.finding, variants=3,
                    mock_response=None, nim_draft=False)
        with mock.patch.object(annotate.subprocess, "run", fake_run):
            annotate._run_nim_draft(
                argparse.Namespace(max_tokens=8192, **base))
            self.assertIn("--max-tokens", seen["cmd"])
            self.assertEqual(
                seen["cmd"][seen["cmd"].index("--max-tokens") + 1],
                "8192")
            annotate._run_nim_draft(
                argparse.Namespace(max_tokens=None, **base))
            self.assertNotIn("--max-tokens", seen["cmd"])


class TestScan(unittest.TestCase):
    def test_clean_variant_no_warnings(self):
        v = {"title": "Reentrancy in withdraw() drains twice",
             "summary": "The balance is read before it is cleared.",
             "impact": "A caller withdraws the same balance twice."}
        self.assertEqual(annotate.scan_variant(v), [])


if __name__ == "__main__":
    unittest.main()
