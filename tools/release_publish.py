"""Build, PyPI upload and git tagging steps for tools/release.py."""

from __future__ import annotations

import os
import shutil
import subprocess

from release_env import DIST, ROOT, VENV_TWINE, assert_publishable, python_bin, run, run_tests
from release_prompts import ask_yes
from release_token import get_pypi_token, verify_pypi_token
from release_version import current_version, package_name


def build_artifacts() -> None:
    DIST.mkdir(exist_ok=True)
    # remove prior artifacts for this exact version only if present later via skip
    run(
        [
            python_bin(),
            "-c",
            "from build.__main__ import main; raise SystemExit(main(['--outdir','dist']))",
        ]
    )
    version = current_version()
    artifacts = sorted(DIST.glob(f"nai_security-{version}*"))
    if not artifacts:
        raise SystemExit(f"No dist artifacts found for {version}")
    run([str(VENV_TWINE if VENV_TWINE.exists() else "twine"), "check", "--strict", *[str(p) for p in artifacts]])


def publish_pypi() -> None:
    verify_pypi_token()

    token = get_pypi_token()
    version = current_version()
    artifacts = sorted(DIST.glob(f"nai_security-{version}*"))
    if not artifacts:
        raise SystemExit(f"No dist artifacts for {version}. Run build first.")

    env = os.environ.copy()
    env["TWINE_USERNAME"] = "__token__"
    env["TWINE_PASSWORD"] = token
    twine = str(VENV_TWINE if VENV_TWINE.exists() else "twine")
    run([twine, "upload", "--skip-existing", *[str(p) for p in artifacts]], env=env)


def build_and_publish() -> None:
    name, version = package_name(), current_version()
    assert_publishable(name, version)
    verify_pypi_token()
    run_tests()
    for stale in DIST.glob(f"nai_security-{version}*"):
        stale.unlink()
    build_artifacts()
    publish_pypi()
    tag = f"v{version}"
    if run(["git", "rev-parse", "-q", "--verify", f"refs/tags/{tag}"], check=False) != 0:
        run(["git", "tag", "-a", tag, "-m", f"Release {version}"])
        run(["git", "push", "origin", tag])
    github_release(tag)
    print(f"Published https://pypi.org/project/{name}/{version}/")


def github_release(tag: str) -> None:
    cmd = ["gh", "release", "create", tag, "--verify-tag", "--notes-from-tag"]
    if not shutil.which("gh") or run(cmd, check=False) != 0:
        print("GitHub release not created; run:", " ".join(cmd))


def git_release(new_version: str, message: str) -> bool:
    files = [
        "pyproject.toml",
        "nai_security/__init__.py",
        "wiki/Upgrading.md",
        f"wiki/upgrading/{new_version}.md",
        "tests/test_dependency_imports.py",
        "docs/changelog.md",
        "uv.lock",
    ]
    existing = [f for f in files if (ROOT / f).exists()]
    run(["git", "add", *existing])
    env = os.environ.copy()
    # Use existing git identity if configured; otherwise fall back to last commit author.
    try:
        name = subprocess.check_output(["git", "config", "user.name"], cwd=ROOT, text=True).strip()
        email = subprocess.check_output(["git", "config", "user.email"], cwd=ROOT, text=True).strip()
    except subprocess.CalledProcessError:
        name = subprocess.check_output(["git", "log", "-1", "--format=%an"], cwd=ROOT, text=True).strip()
        email = subprocess.check_output(["git", "log", "-1", "--format=%ae"], cwd=ROOT, text=True).strip()
    env["GIT_AUTHOR_NAME"] = name
    env["GIT_AUTHOR_EMAIL"] = email
    env["GIT_COMMITTER_NAME"] = name
    env["GIT_COMMITTER_EMAIL"] = email
    run(["git", "commit", "-m", message], env=env)
    tag = f"v{new_version}"
    run(["git", "tag", "-a", tag, "-m", f"Release {new_version}"], env=env)
    if not ask_yes("Push commit and tag to origin?", default=True):
        return False
    run(["git", "push", "origin", "HEAD"], env=env)
    run(["git", "push", "origin", tag], env=env)
    return True
