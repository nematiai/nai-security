"""Build, PyPI upload and git tagging steps for tools/release.py."""

from __future__ import annotations

import os
import re
import subprocess

from release_env import (
    DIST,
    PYPROJECT,
    ROOT,
    VENV_TWINE,
    ask_yes,
    assert_publishable,
    current_version,
    load_dotenv,
    python_bin,
    release_env_file,
    run,
    run_tests,
)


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
    run([str(VENV_TWINE if VENV_TWINE.exists() else "twine"), "check", *[str(p) for p in artifacts]])


def package_name() -> str:
    text = PYPROJECT.read_text(encoding="utf-8")
    match = re.search(r'^name\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not match:
        raise SystemExit("Could not find package name in pyproject.toml")
    return match.group(1)


def get_pypi_token() -> str:
    load_dotenv()
    token = os.environ["PYPI_TOKEN"].strip() if "PYPI_TOKEN" in os.environ else ""
    if not token:
        raise SystemExit(f"PYPI_TOKEN missing. Add it to {release_env_file()}")
    if not token.startswith("pypi-"):
        raise SystemExit("PYPI_TOKEN must start with 'pypi-'")
    return token


def verify_pypi_token() -> None:
    """Validate .env PYPI_TOKEN against PyPI upload API before any release work."""
    import requests

    token = get_pypi_token()
    name = package_name()
    print(f"Checking PyPI API token for project '{name}'...")

    # Authenticated probe without uploading a real file.
    # Valid token + incomplete form => HTTP 400.
    # Invalid/wrong-project token => HTTP 403 Invalid API Token.
    response = requests.post(
        "https://upload.pypi.org/legacy/",
        auth=("__token__", token),
        data={
            ":action": "file_upload",
            "protocol_version": "1",
            "name": name,
            "version": "0.0.0+token-check",
            "content": "",
        },
        timeout=30,
    )
    body = response.text or ""
    title = ""
    if "<title>" in body:
        title = body.split("<title>", 1)[1].split("</title>", 1)[0].strip()

    if response.status_code == 403 or "Invalid API Token" in body or "Invalid API Token" in title:
        detail = title or body[:240].replace("\n", " ")
        raise SystemExit(
            "PyPI API token verification FAILED.\n"
            f"HTTP {response.status_code}: {detail}\n"
            "Fix: create a token scoped to this project (or entire account) "
            "and update PYPI_TOKEN in .env"
        )

    if response.status_code >= 500:
        raise SystemExit(f"PyPI API token verification FAILED: server error HTTP {response.status_code}")

    # 400 (missing/invalid file) means auth succeeded for this project.
    print(f"PyPI API token OK (auth accepted for '{name}', probe HTTP {response.status_code}).")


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
    print(f"Published https://pypi.org/project/{name}/{version}/")


def git_release(new_version: str, message: str) -> None:
    files = [
        "pyproject.toml",
        "nai_security/__init__.py",
        "wiki/Upgrading.md",
        f"wiki/upgrading/{new_version}.md",
        "tests/test_dependency_imports.py",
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
    if ask_yes("Push commit and tag to origin?", default=True):
        run(["git", "push", "origin", "HEAD"], env=env)
        run(["git", "push", "origin", tag], env=env)
