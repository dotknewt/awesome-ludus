"""Standalone checks for per-role semantic version bumps."""

from pathlib import Path
import os
import re
import subprocess

import yaml


_SEMVER = re.compile(r"\A([0-9]+)\.([0-9]+)\.([0-9]+)\Z")


def parse_semver(s: str) -> tuple[int, int, int]:
    """Parse a digits-only MAJOR.MINOR.PATCH version."""
    if not isinstance(s, str):
        raise ValueError(f"invalid semantic version: {s!r}")
    match = _SEMVER.fullmatch(s)
    if match is None:
        raise ValueError(f"invalid semantic version: {s!r}")
    return (
        int(match.group(1)),
        int(match.group(2)),
        int(match.group(3)),
    )


def _git_env() -> dict[str, str]:
    env = os.environ.copy()
    for variable in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        env.pop(variable, None)
    return env


def _verify_revision(repo: Path, revision: str) -> None:
    result = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"{revision}^{{commit}}"],
        cwd=repo,
        text=True,
        capture_output=True,
        env=_git_env(),
    )
    if result.returncode != 0:
        raise ValueError(f"invalid revision {revision!r}")


def _role_names_at(repo: Path, revision: str, roles_dir: str) -> list[str]:
    tree = subprocess.run(
        ["git", "ls-tree", "-d", "--name-only", revision, "--", roles_dir],
        cwd=repo,
        text=True,
        capture_output=True,
        env=_git_env(),
    )
    if tree.returncode != 0:
        raise subprocess.CalledProcessError(
            tree.returncode,
            tree.args,
            output=tree.stdout,
            stderr=tree.stderr,
        )
    if roles_dir not in tree.stdout.splitlines():
        return []
    result = subprocess.run(
        ["git", "ls-tree", "-d", "--name-only", f"{revision}:{roles_dir}"],
        cwd=repo,
        check=True,
        text=True,
        capture_output=True,
        env=_git_env(),
    )
    return sorted(result.stdout.splitlines())


def _version_at(
    repo: Path, revision: str, role_name: str, version_path: str
) -> tuple[int, int, int]:
    result = subprocess.run(
        ["git", "show", f"{revision}:{version_path}"],
        cwd=repo,
        text=True,
        capture_output=True,
        env=_git_env(),
    )
    if result.returncode != 0:
        return (0, 0, 0)
    try:
        document = yaml.safe_load(result.stdout) or {}
        return parse_semver(document["version"])
    except (KeyError, TypeError, ValueError, yaml.YAMLError) as exc:
        raise ValueError(
            f"invalid version for role {role_name} at {revision}: {exc}"
        ) from exc


def changed_roles_without_bump(
    repo: Path,
    base: str,
    head: str = "HEAD",
    roles_dir: str = "ansible/roles",
) -> list[str]:
    """Return existing base roles changed without a strictly greater version."""
    roles_tree = roles_dir.rstrip("/")
    _verify_revision(repo, base)
    _verify_revision(repo, head)
    head_roles = set(_role_names_at(repo, head, roles_tree))
    changed = []
    for role_name in _role_names_at(repo, base, roles_tree):
        if role_name not in head_roles:
            continue
        role_path = f"{roles_tree}/{role_name}"
        diff = subprocess.run(
            ["git", "diff", "--quiet", base, head, "--", role_path],
            cwd=repo,
            env=_git_env(),
        )
        if diff.returncode == 0:
            continue
        if diff.returncode != 1:
            raise subprocess.CalledProcessError(diff.returncode, diff.args)
        base_version = _version_at(
            repo, base, role_name, f"{role_path}/meta/version.yml"
        )
        head_version = _version_at(
            repo, head, role_name, f"{role_path}/meta/version.yml"
        )
        if head_version <= base_version:
            changed.append(role_name)
    return changed
