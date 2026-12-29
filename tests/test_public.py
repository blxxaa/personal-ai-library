"""Public smoke tests. Build a fresh synthetic library per test."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1] / "tools"


class PublicDemo(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "示例库"
        self.cmd("init_library.py")

    def cmd(self, tool, *args, fail=False):
        result = subprocess.run(
            [sys.executable, str(TOOLS / tool), *args], cwd=self.db.parent,
            env={**os.environ, "PKB_ROOT": str(self.db), "PYTHONUTF8": "1"},
            capture_output=True, encoding="utf-8", timeout=40)
        self.assertEqual(result.returncode == 0, not fail, result.stderr + result.stdout)
        return result.stdout

    def prepare(self):
        data = json.loads(self.cmd("pkb.py", "new-entry", "--type", "source",
            "--title", "摄影布光练习", "--summary", "虚构示例：用反光板减少阴影。",
            "--tag", "摄影", "--body-file", str(TOOLS.parent/"examples/lighting.md"), "--source", "https://example.org/light", "--json"))
        self.assertFalse(list((self.db / "vault").rglob("SRC-*.md")))
        return data

    def test_init_refuses_existing_path(self):
        registry = self.db / ".pkb/id-registry.json"
        before = registry.read_bytes()
        self.cmd("init_library.py", fail=True)
        self.assertEqual(before, registry.read_bytes())

    def test_roundtrip(self):
        meta = self.prepare()
        for action in ("confirm-preview", "apply-update"):
            self.cmd("pkb.py", action, "--preview", meta["preview_json"])
        result = json.loads(self.cmd("pkb.py", "search", "--query", "摄影", "--json"))
        self.assertEqual(result["results"][0]["id"], meta["id"])
        self.assertEqual(json.loads(self.cmd("pkb.py", "validate", "--json"))["error_count"], 0)

    def test_cannot_skip_confirmation(self):
        meta = self.prepare()
        self.cmd("pkb.py", "apply-update", "--preview", meta["preview_json"], fail=True)
        self.assertFalse(list((self.db / "vault").rglob("SRC-*.md")))

    def test_edited_preview_is_blocked(self):
        meta = self.prepare()
        self.cmd("pkb.py", "confirm-preview", "--preview", meta["preview_json"])
        with Path(meta["preview_md"]).open("a", encoding="utf-8") as stream:
            stream.write("修改内容")
        self.cmd("pkb.py", "apply-update", "--preview", meta["preview_json"], fail=True)
        self.assertFalse(list((self.db / "vault").rglob("SRC-*.md")))

    def test_read_text_offline(self):
        note = self.db / "inbox/demo.md"
        note.write_text("虚构摄影练习", encoding="utf-8")
        result = json.loads(self.cmd("pkb_qwen_manager.py", "read", "--file", str(note),
            "--allowed-root", str(note.parent), "--no-llm", "--json"))
        self.assertEqual(result["model_calls"], 0)
        self.assertEqual(result["read_status"], "ok")

    def test_health_does_not_write_notes(self):
        result = json.loads(self.cmd("pkb_qwen_manager.py", "maintain", "--action", "health", "--json"))
        self.assertEqual(result["model_calls"], 0)
        self.assertFalse(result["auto_modified_formal_vault"])
        self.assertFalse(list((self.db / "vault").rglob("*.md")))

    def test_update_roundtrip(self):
        meta = self.prepare()
        for action in ("confirm-preview", "apply-update"):
            self.cmd("pkb.py", action, "--preview", meta["preview_json"])
        note = self.db / "vault" / meta["target_rel_path"]
        previous = note.read_text(encoding="utf-8")
        self.assertIn("窗边人像补光", previous)
        revision = self.db.parent / "revision.md"
        revision.write_text(previous + "\n新增一条拍摄记录。\n", encoding="utf-8")
        update = json.loads(self.cmd("pkb.py", "prepare-update", "--id", meta["id"],
                                     "--content-file", str(revision), "--json"))
        self.assertEqual(note.read_text(encoding="utf-8"), previous)
        for action in ("confirm-preview", "apply-update"):
            self.cmd("pkb.py", action, "--preview", update["preview_json"])
        self.assertIn("新增一条拍摄记录", note.read_text(encoding="utf-8"))
        self.assertEqual(json.loads(self.cmd("pkb.py", "validate", "--json"))["error_count"], 0)
