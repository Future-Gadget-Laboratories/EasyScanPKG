"""Default Sonar project key shared by sonar-scan and the easyscan adapter.

Community edition stores one result per project key. A silent ``local-scan``
fallback made concurrent scans overwrite each other. Callers that pass
``--project-key`` or ``SONARQUBE_PROJECT_KEY`` keep that value. Otherwise the
key is derived from the repo name and branch, or from the workspace directory
when git is unavailable.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

_MAX_LEN = 80
_FALLBACK = "workspace"
_KEEP = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
_GIT_ENV_BLOCK = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")


@dataclass(frozen=True)
class ResolvedProjectKey:
    key: str
    source: str  # "explicit", "env", or "derived"


def _nonempty(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def sanitize(value: str) -> str:
    """Keep Sonar key characters, collapse gaps, and guarantee a non-digit key."""
    collapsed: list[str] = []
    for ch in value:
        mapped = ch if ch in _KEEP else "-"
        if mapped == "-" and collapsed and collapsed[-1] == "-":
            continue
        collapsed.append(mapped)
    text = "".join(collapsed).strip(".-")
    if len(text) > _MAX_LEN:
        text = text[:_MAX_LEN].rstrip(".-")
    if not text or text.isdigit():
        return _FALLBACK
    return text


def _git(workspace: Path, *args: str) -> str | None:
    env = os.environ.copy()
    for name in _GIT_ENV_BLOCK:
        env.pop(name, None)
    try:
        proc = subprocess.run(
            ["git", "-C", str(workspace), *args],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    text = proc.stdout.strip()
    return text or None


def remote_repo_name(url: str) -> str:
    """Last path segment of a remote URL, without host, userinfo, or ``.git``."""
    cleaned = url.strip().rstrip("/")
    if "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
    if cleaned.endswith(".git"):
        cleaned = cleaned[: -len(".git")]
    cleaned = cleaned.rstrip("/")
    if "/" in cleaned:
        cleaned = cleaned.rsplit("/", 1)[-1]
    if ":" in cleaned:
        cleaned = cleaned.rsplit(":", 1)[-1]
    return cleaned


def _inside_work_tree(workspace: Path) -> bool:
    return _git(workspace, "rev-parse", "--is-inside-work-tree") == "true"


def repo_name(workspace: Path) -> str:
    url = _git(workspace, "remote", "get-url", "origin")
    if url:
        name = remote_repo_name(url)
        if name:
            return name
    top = _git(workspace, "rev-parse", "--show-toplevel")
    if top:
        return Path(top).name
    return Path(workspace).name


def branch_name(workspace: Path) -> str | None:
    ref = _git(workspace, "rev-parse", "--abbrev-ref", "HEAD")
    if ref and ref != "HEAD":
        return ref
    sha = _git(workspace, "rev-parse", "--short", "HEAD")
    if sha:
        return f"detached-{sha}"
    if ref == "HEAD":
        return "detached"
    return None


def derive_default_key(workspace: Path | str) -> str:
    """Repo-and-branch key, or the workspace directory name when git cannot be used."""
    path = Path(workspace)
    if not _inside_work_tree(path):
        return sanitize(path.name)
    repo = repo_name(path)
    branch = branch_name(path)
    if branch:
        return sanitize(f"{repo}-{branch}")
    return sanitize(repo)


def resolve_project_key(
    workspace: Path | str,
    *,
    explicit: str | None = None,
    env_key: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> ResolvedProjectKey:
    """Explicit key, then ``SONARQUBE_PROJECT_KEY`` / ``env_key``, else derived.

    ``environ`` defaults to ``os.environ``. Tests pass their own mapping so a
    developer machine's ``SONARQUBE_PROJECT_KEY`` cannot leak in. This function
    does not read ``~/.config/sft`` files; callers that source those files
    export the variables first. ``env_key`` is the already-resolved credential
    or context key and wins over ``environ``.
    """
    env = os.environ if environ is None else environ
    chosen = _nonempty(explicit)
    if chosen:
        return ResolvedProjectKey(chosen, "explicit")
    from_env = _nonempty(env_key)
    if from_env is None:
        from_env = _nonempty(env.get("SONARQUBE_PROJECT_KEY"))
    if from_env:
        return ResolvedProjectKey(from_env, "env")
    return ResolvedProjectKey(derive_default_key(workspace), "derived")


def format_warning(key: str, source: str) -> str | None:
    """Stderr warning for a derived key, or for an explicit shared ``local-scan``."""
    shared = (
        "Community edition keeps one result per key, so concurrent scans of the "
        "same repo/branch can still overwrite each other. "
        "Pass --project-key for a stable unique key."
    )
    if source == "derived":
        return (
            "warning: no --project-key or SONARQUBE_PROJECT_KEY was set; "
            f"using derived project key '{key}'. {shared}"
        )
    if key == "local-scan" and source in {"explicit", "env"}:
        return f"warning: project key 'local-scan' is in use. {shared}"
    return None


def checklist_project_key(
    workspace: Path | str,
    *,
    recorded: str | None = None,
    explicit: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Checklist key: the key the adapter recorded, the flag, else the resolver."""
    chosen = _nonempty(recorded)
    if chosen:
        return chosen
    return resolve_project_key(workspace, explicit=explicit, environ=environ).key


def main(argv: list[str] | None = None, *, out=None, err=None) -> int:
    parser = argparse.ArgumentParser(description="Resolve the Sonar project key")
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--explicit", default="")
    args = parser.parse_args(argv)
    resolved = resolve_project_key(args.workspace, explicit=args.explicit)
    message = format_warning(resolved.key, resolved.source)
    if message:
        print(message, file=err or sys.stderr)
    print(resolved.key, file=out or sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
