"""Default project-key derivation. No Docker, no ~/.config/sft reads."""

from __future__ import annotations

import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import default_project_key as keys  # noqa: E402
from scanners.sonar import SonarScanner, resolve_adapter_key  # noqa: E402


def _git(path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        env.pop(name, None)
    return subprocess.run(
        ["git", "-C", str(path), *args],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )


def _init_repo(path: Path, *, remote: str | None = None, branch: str = "main") -> None:
    path.mkdir(parents=True, exist_ok=True)
    init = _git(path, "init", "-b", "main")
    if init.returncode != 0:
        raise AssertionError(init.stderr)
    cfg_email = _git(path, "config", "user.email", "keyguard-test@example.com")
    cfg_name = _git(path, "config", "user.name", "Keyguard Test")
    if cfg_email.returncode != 0 or cfg_name.returncode != 0:
        raise AssertionError(cfg_email.stderr or cfg_name.stderr)
    (path / "README").write_text("test\n", encoding="utf-8")
    if _git(path, "add", "README").returncode != 0:
        raise AssertionError("git add failed")
    _git(path, "config", "commit.gpgsign", "false")
    commit = _git(path, "-c", "core.hooksPath=/dev/null", "commit", "-m", "init")
    if commit.returncode != 0:
        raise AssertionError(commit.stderr)
    if branch != "main":
        checkout = _git(path, "checkout", "-b", branch)
        if checkout.returncode != 0:
            raise AssertionError(checkout.stderr)
    if remote:
        added = _git(path, "remote", "add", "origin", remote)
        if added.returncode != 0:
            raise AssertionError(added.stderr)


class SanitizeTests(unittest.TestCase):
    def test_maps_slashes_spaces_and_odd_characters(self) -> None:
        self.assertEqual(keys.sanitize("jan/easyscan keyguard"), "jan-easyscan-keyguard")
        self.assertEqual(keys.sanitize("a/b c++"), "a-b-c")
        self.assertEqual(keys.sanitize("foo---bar"), "foo-bar")
        self.assertEqual(keys.sanitize(".start-"), "start")
        self.assertEqual(keys.sanitize("keep.dot_under"), "keep.dot_under")

    def test_empty_or_all_digits_fall_back(self) -> None:
        self.assertEqual(keys.sanitize(""), _FALLBACK())
        self.assertEqual(keys.sanitize("///"), _FALLBACK())
        self.assertEqual(keys.sanitize("..."), _FALLBACK())
        self.assertEqual(keys.sanitize("12345"), _FALLBACK())
        self.assertEqual(keys.sanitize("123-456"), "123-456")

    def test_caps_length(self) -> None:
        text = keys.sanitize("a" * 120)
        self.assertEqual(len(text), 80)
        self.assertFalse(text.endswith("-"))
        self.assertFalse(text.endswith("."))


def _FALLBACK() -> str:
    return "workspace"


class DeriveTests(unittest.TestCase):
    def test_repo_and_branch_from_remote(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "checkout"
            _init_repo(
                repo,
                remote="https://github.com/example/EasyScanPKG.git",
                branch="jan/easyscan-keyguard-1202",
            )
            resolved = keys.resolve_project_key(repo, environ={})
        self.assertEqual(resolved.source, "derived")
        self.assertEqual(resolved.key, "EasyScanPKG-jan-easyscan-keyguard-1202")
        self.assertNotEqual(resolved.key, "local-scan")

    def test_scp_remote_and_userinfo_stay_out_of_the_key(self) -> None:
        secret = "ghp_should_not_appear"
        with tempfile.TemporaryDirectory() as tmp:
            scp = Path(tmp) / "scp"
            _init_repo(scp, remote="git@github.com:example/EasyScanPKG.git", branch="main")
            self.assertEqual(
                keys.resolve_project_key(scp, environ={}).key,
                "EasyScanPKG-main",
            )
            leaked = Path(tmp) / "leaked"
            _init_repo(
                leaked,
                remote=f"https://user:{secret}@github.com/example/EasyScanPKG.git",
                branch="main",
            )
            key = keys.resolve_project_key(leaked, environ={}).key
        self.assertEqual(key, "EasyScanPKG-main")
        self.assertNotIn(secret, key)
        self.assertNotIn("github.com", key)

    def test_directory_fallback_when_git_is_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plain = Path(tmp) / "My App"
            plain.mkdir()
            resolved = keys.resolve_project_key(plain, environ={})
        self.assertEqual(resolved.source, "derived")
        self.assertEqual(resolved.key, "My-App")

    def test_toplevel_basename_when_origin_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "solo-repo"
            _init_repo(repo, branch="feature/odd name")
            resolved = keys.resolve_project_key(repo, environ={})
        self.assertEqual(resolved.key, "solo-repo-feature-odd-name")

    def test_detached_head_uses_short_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "det"
            _init_repo(repo, remote="https://example.com/EasyScanPKG.git")
            detach = _git(repo, "checkout", "--detach")
            self.assertEqual(detach.returncode, 0, detach.stderr)
            sha = _git(repo, "rev-parse", "--short", "HEAD").stdout.strip()
            resolved = keys.resolve_project_key(repo, environ={})
        self.assertEqual(resolved.key, f"EasyScanPKG-detached-{sha}")

    def test_git_dir_in_process_env_does_not_override_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "isolated"
            _init_repo(repo, remote="https://example.com/EasyScanPKG.git", branch="main")
            with patch.dict(os.environ, {"GIT_DIR": str(ROOT / ".git")}):
                resolved = keys.resolve_project_key(repo, environ={})
        self.assertEqual(resolved.key, "EasyScanPKG-main")


class ResolveTests(unittest.TestCase):
    def _repo(self, tmp: str) -> Path:
        repo = Path(tmp) / "EasyScanPKG"
        _init_repo(repo, remote="https://example.com/EasyScanPKG.git", branch="main")
        return repo

    def test_explicit_key_wins_over_env_and_is_not_rewritten(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._repo(tmp)
            resolved = keys.resolve_project_key(
                repo,
                explicit="  flag-key  ",
                environ={"SONARQUBE_PROJECT_KEY": "env-key"},
            )
            digits = keys.resolve_project_key(repo, explicit="12345", environ={})
        self.assertEqual(resolved.key, "flag-key")
        self.assertEqual(resolved.source, "explicit")
        self.assertEqual(digits.key, "12345")
        self.assertEqual(digits.source, "explicit")

    def test_env_wins_when_flag_is_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._repo(tmp)
            resolved = keys.resolve_project_key(
                repo,
                explicit="   ",
                env_key="from-creds",
                environ={"SONARQUBE_PROJECT_KEY": "from-env"},
            )
            blank = keys.resolve_project_key(
                repo,
                explicit=None,
                environ={"SONARQUBE_PROJECT_KEY": "   "},
            )
        self.assertEqual((resolved.key, resolved.source), ("from-creds", "env"))
        self.assertEqual(blank.source, "derived")
        self.assertEqual(blank.key, "EasyScanPKG-main")

    def test_process_env_is_ignored_when_caller_passes_a_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._repo(tmp)
            with patch.dict(os.environ, {"SONARQUBE_PROJECT_KEY": "local-scan"}):
                resolved = keys.resolve_project_key(repo, environ={})
        self.assertEqual(resolved.key, "EasyScanPKG-main")
        self.assertNotEqual(resolved.key, "local-scan")

    def test_local_scan_env_is_kept(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._repo(tmp)
            resolved = keys.resolve_project_key(
                repo,
                environ={"SONARQUBE_PROJECT_KEY": "local-scan"},
            )
        self.assertEqual((resolved.key, resolved.source), ("local-scan", "env"))


class WarningTests(unittest.TestCase):
    def test_derived_warning_names_the_key_and_the_shared_result(self) -> None:
        message = keys.format_warning("EasyScanPKG-main", "derived")
        self.assertIsNotNone(message)
        assert message is not None
        self.assertIn("no --project-key or SONARQUBE_PROJECT_KEY was set", message)
        self.assertIn("EasyScanPKG-main", message)
        self.assertIn("one result per key", message)
        self.assertIn("concurrent scans", message)
        self.assertIn("--project-key", message)
        self.assertIsNone(keys.format_warning("custom-key", "explicit"))
        self.assertIsNone(keys.format_warning("custom-key", "env"))

    def test_explicit_local_scan_warns_without_being_replaced(self) -> None:
        message = keys.format_warning("local-scan", "explicit")
        self.assertIsNotNone(message)
        assert message is not None
        self.assertIn("local-scan", message)
        self.assertIn("one result per key", message)
        self.assertIn("--project-key", message)
        self.assertNotIn("no --project-key or SONARQUBE_PROJECT_KEY was set", message)


class CliTests(unittest.TestCase):
    def test_cli_prints_key_on_stdout_and_warning_on_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "EasyScanPKG"
            _init_repo(repo, remote="https://example.com/EasyScanPKG.git", branch="main")
            out, err = io.StringIO(), io.StringIO()
            env = os.environ.copy()
            env.pop("SONARQUBE_PROJECT_KEY", None)
            with patch.dict(os.environ, env, clear=True):
                code = keys.main(["--workspace", str(repo), "--explicit="], out=out, err=err)
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue().strip(), "EasyScanPKG-main")
        self.assertNotIn("warning", out.getvalue())
        self.assertIn("using derived project key 'EasyScanPKG-main'", err.getvalue())

    def test_cli_env_key_suppresses_derived_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "EasyScanPKG"
            _init_repo(repo, remote="https://example.com/EasyScanPKG.git")
            out, err = io.StringIO(), io.StringIO()
            env = os.environ.copy()
            env["SONARQUBE_PROJECT_KEY"] = "from-env"
            with patch.dict(os.environ, env, clear=True):
                code = keys.main(["--workspace", str(repo)], out=out, err=err)
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue().strip(), "from-env")
        self.assertEqual(err.getvalue(), "")


class WiringTests(unittest.TestCase):
    def test_sonar_scan_has_no_silent_local_scan_fallback(self) -> None:
        text = (ROOT / "bin" / "sonar-scan").read_text(encoding="utf-8")
        self.assertNotIn("local-scan", text)
        self.assertIn("default_project_key.py", text)
        self.assertIn('echo "    key=$PROJECT_KEY"', text)
        self.assertEqual(text.count("python3 - <<'PY'"), 1)
        self.assertIn('SFT_PROJECT_KEY="$PROJECT_KEY" SFT_SCAN_WORKSPACE="$WORKSPACE"', text)
        self.assertIn("  -e SONAR_TOKEN \\\n", text)
        self.assertIn("  --entrypoint sonar-scanner \\\n", text)
        self.assertIn("derived", text.lower())

    def test_adapter_passes_the_same_key_it_resolves(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "EasyScanPKG"
            _init_repo(repo, remote="https://example.com/EasyScanPKG.git", branch="main")
            resolved = resolve_adapter_key(repo, {}, None, environ={})
            argv = SonarScanner()._scan_argv(repo, {"sources": "lib"}, resolved.key)
            listed = keys.checklist_project_key(repo, environ={})
        self.assertEqual(resolved.key, "EasyScanPKG-main")
        self.assertEqual(listed, resolved.key)
        self.assertEqual(argv[argv.index("--project-key") + 1], resolved.key)
        self.assertNotIn("SONAR_TOKEN", " ".join(argv))
        self.assertNotIn("-Dsonar.token", " ".join(argv))

    def test_adapter_prefers_flag_then_credential_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "plain"
            repo.mkdir()
            flagged = resolve_adapter_key(
                repo,
                {"project_key": "flag-key"},
                "cred-key",
                environ={"SONARQUBE_PROJECT_KEY": "env-key"},
            )
            creds = resolve_adapter_key(
                repo,
                {},
                "cred-key",
                environ={"SONARQUBE_PROJECT_KEY": "env-key"},
            )
        self.assertEqual((flagged.key, flagged.source), ("flag-key", "explicit"))
        self.assertEqual((creds.key, creds.source), ("cred-key", "env"))

    def test_checklist_prefers_recorded_adapter_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "My App"
            repo.mkdir()
            recorded = keys.checklist_project_key(
                repo,
                recorded="from-adapter",
                explicit="from-flag",
                environ={"SONARQUBE_PROJECT_KEY": "local-scan"},
            )
            flagged = keys.checklist_project_key(repo, explicit="from-flag", environ={})
            derived = keys.checklist_project_key(repo, environ={})
        self.assertEqual(recorded, "from-adapter")
        self.assertEqual(flagged, "from-flag")
        self.assertEqual(derived, "My-App")
        self.assertNotEqual(derived, repo.name)

    def test_derived_warning_is_printed_when_the_scan_will_run(self) -> None:
        from scanners.sonar import _warn_adapter_key

        buf = io.StringIO()
        resolved = keys.ResolvedProjectKey("EasyScanPKG-main", "derived")
        with patch("scanners.sonar.sys.stderr", buf):
            _warn_adapter_key(resolved, ran_scan=True)
        self.assertIn("EasyScanPKG-main", buf.getvalue())

        quiet = io.StringIO()
        shared = keys.ResolvedProjectKey("local-scan", "env")
        with patch("scanners.sonar.sys.stderr", quiet):
            _warn_adapter_key(shared, ran_scan=True)
        self.assertEqual(quiet.getvalue(), "")

        export_only = io.StringIO()
        with patch("scanners.sonar.sys.stderr", export_only):
            _warn_adapter_key(shared, ran_scan=False)
        self.assertIn("local-scan", export_only.getvalue())


if __name__ == "__main__":
    unittest.main()
