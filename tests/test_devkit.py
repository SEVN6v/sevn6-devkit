import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import patch

from sevn6_devkit.__main__ import main
from sevn6_devkit.scanners import check_android, check_game, check_project, check_secrets


class DevKitTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "مشروع تجريبي"
        self.root.mkdir()

    def add(self, name, data):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(data, encoding="utf-8")
        return p

    def codes(self, fn):
        return {x["code"] for x in fn(self.root)}

    def cli(self, *args):
        o, e = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
            status = main(args)
        return status, o.getvalue(), e.getvalue()

    def test_documents_disabled_findings_correctly(self):
        self.assertEqual(self.codes(check_project), {"project.readme", "project.license"})
        self.add("README.md", "Project")
        self.add("LICENSE", "MIT")
        self.assertEqual(self.codes(check_project), set())

    def test_duplicate_and_bad_config(self):
        self.add("one.txt", "same")
        self.add("اثنان.txt", "same")
        self.add("package.json", "{")
        self.assertTrue({"project.duplicate", "project.bad_json"} <= self.codes(check_project))

    def test_dependency_lock_missing(self):
        self.add("package.json", '{"dependencies":{"one":"^1.0.0"}}')
        self.assertIn("project.lockfile", self.codes(check_project))
        self.add("package-lock.json", "{}")
        self.assertNotIn("project.lockfile", self.codes(check_project))

    def test_android_valid(self):
        path = Path("examples/android")
        self.assertFalse(any(x["severity"] == "error" for x in check_android(path)))

    def test_android_rules(self):
        self.add("app/src/main/AndroidManifest.xml", '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><uses-permission android:name="android.permission.RECORD_AUDIO"/><application android:icon="@drawable/missing"><meta-data android:value="ca-app-pub-3940256099942544~0000000000"/></application></manifest>')
        self.add("app/build.gradle", 'applicationId = "not-valid"\nminSdk 34\ntargetSdk 30\ncompileSdk 35\nversionCode 0\nversionName ""')
        expected = {"android.permission", "android.icon_unresolved", "android.test_ads", "android.application_id", "android.sdk_order", "android.version_code", "android.version_name"}
        self.assertTrue(expected <= self.codes(check_android))

    def test_android_dynamic_is_unknown(self):
        self.add("build.gradle.kts", "targetSdk = libs.versions.target.get().toInt()")
        self.assertIn("android.value_unresolved", self.codes(check_android))

    def test_dtd_refusal(self):
        self.add("AndroidManifest.xml", '<!DOCTYPE x [<!ENTITY t SYSTEM "file:///nonexistent">]><manifest>&t;</manifest>')
        self.assertIn("android.manifest_invalid", self.codes(check_android))

    def test_engine_markers_and_refs(self):
        self.add("project.godot", '[application]\nrun/main_scene="res://main.tscn"')
        self.add("ProjectSettings/ProjectVersion.txt", "m_EditorVersion: fixture")
        self.add("Assets/shape.txt", "synthetic")
        self.add("Demo.uproject", "{}")
        self.add("index.html", '<img src="missing.png">')
        self.add("package.json", '{"dependencies":{"three":"0.1.0"}}')
        rr = check_game(self.root)
        self.assertTrue({"game.godot_scene", "game.unity_manifest", "game.unity_meta", "game.html_reference", "game.license"} <= {r["code"] for r in rr})
        self.assertSetEqual(set(next(r["engines"] for r in rr if r["code"] == "game.engines")), {"Godot", "Unity", "Unreal Engine", "HTML5", "Three.js"})

    def test_scanner_redacts_and_preserves_input(self):
        secret = "ghp_" + "S" * 30
        p = self.add("contains-" + secret + ".py", 'access_token = "' + secret + '"')
        self.add(".env", "NEVER_OPEN_THIS_VALUE")
        pre = hashlib.sha256(p.read_bytes()).digest()
        rc, json_text, _ = self.cli("privacy", str(self.root), "--format", "json", "--lang", "ar")
        self.assertEqual(rc, 2)
        self.assertNotIn(secret, json_text)
        self.assertNotIn("NEVER_OPEN_THIS_VALUE", json_text)
        self.assertNotIn("contains-", json_text)
        self.assertNotIn(str(self.root), json_text)
        self.assertIn("محجوبان", json_text)
        self.assertEqual(pre, hashlib.sha256(p.read_bytes()).digest())

    def test_example_does_not_mask_later_finding(self):
        self.add("settings.py", 'password = "example-placeholder"\n' + 'password ' + '= "' + 'fictional-value-for-testing' + '"')
        self.add("contacts.txt", "maintainer@example.test\nfictional-user" + "@" + "invalid.test")
        issues = check_secrets(self.root)
        matches = {x["code"]: x.get("line") for x in issues}
        self.assertEqual(matches["credentials.inline"], 2)
        self.assertEqual(matches["credentials.pii"], 2)

    def test_symlinks_never_followed(self):
        tgt = Path(self.tmp.name) / "outside"
        tgt.mkdir()
        (tgt / "readme").write_text("private", encoding="utf-8")
        link = self.root / "danger"
        try:
            link.symlink_to(tgt, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Symlink creation is unavailable on this runner")
        self.assertIn("scan.link", self.codes(check_project))

    def test_limit_on_large_tree(self):
        for i in range(256):
            self.add(f"d/{i}.txt", str(i))
        self.assertIn("scan.limit", {x["code"] for x in check_project(self.root, 12)})

    def test_large_asset_is_not_hashed(self):
        p = self.root / "asset.bin"
        with p.open("wb") as f:
            f.truncate(11 * 1024 * 1024)
        self.assertIn("project.large", self.codes(check_project))

    def test_no_network_or_file_mutation_all_commands(self):
        p = self.add("release.json", '{"release":"0.1", "tests":["QA"]}')
        before = {q.relative_to(self.root): q.read_bytes() for q in self.root.rglob("*") if q.is_file()}
        with patch("socket.socket", side_effect=AssertionError("network forbidden")):
            for t in ("inspect", "android", "privacy", "release", "game"):
                s, _, _ = self.cli(t, str(p if t == "release" else self.root), "--fail-on", "never")
                self.assertEqual(s, 0)
        self.assertEqual(before, {q.relative_to(self.root): q.read_bytes() for q in self.root.rglob("*") if q.is_file()})

    def test_release_commands_html_escaping(self):
        p = self.add("release.json", '{"release":"v0.1", "changes":["<script>alert(1)</script>"],"issues":["أصل"],"checklist":["Ready?"]}')
        for lang in ("ar", "en"):
            rc, txt, _ = self.cli("release", str(p), "--format", "html", "--lang", lang)
            self.assertEqual(rc, 0)
            self.assertIn('dir="rtl"' if lang == "ar" else 'dir="ltr"', txt)
            self.assertIn("&lt;script&gt;", txt)
            self.assertNotIn("<script>", txt)
        rc, txt, _ = self.cli("release", str(p), "--format", "json")
        self.assertEqual(json.loads(txt)["schema_version"], 1)
        rc, txt, _ = self.cli("release", str(p), "--format", "markdown")
        self.assertIn("## Known issues", txt)

    def test_malformed_release_rejected(self):
        p = self.add("release.json", "{not json}")
        rc, _, err = self.cli("release", str(p))
        self.assertEqual(rc, 1)
        self.assertNotIn(str(p), err)

    def test_arabic_pipes_under_legacy_encoding(self):
        good = self.add("release.json", '{"release":"إصدار تجريبي"}')
        bad = self.add("invalid.json", "{broken")
        env = {**os.environ, "PYTHONIOENCODING": "cp1252:strict"}
        for path, status in ((good, 0), (bad, 1)):
            with self.subTest(path=path.name):
                result = subprocess.run(
                    [sys.executable, "-m", "sevn6_devkit", "release", str(path),
                     "--format", "json", "--lang", "ar"], env=env,
                    capture_output=True, timeout=20,
                )
                self.assertEqual(result.returncode, status)
                if status == 0:
                    self.assertEqual(json.loads(result.stdout.decode("utf-8"))["release"], "إصدار تجريبي")
                    self.assertEqual(result.stderr, b"")
                else:
                    self.assertIn("المدخل غير صالح", result.stderr.decode("utf-8"))
                    self.assertEqual(result.stdout, b"")

    def test_cli_invalid_target_hides_absolute_path(self):
        rc, _, err = self.cli("inspect", str(self.root / "not-here"))
        self.assertEqual(rc, 1)
        self.assertNotIn(str(self.root), err)


if __name__ == "__main__":
    unittest.main()
