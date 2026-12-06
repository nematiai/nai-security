"""Paths, prompts, shell and version-file helpers shared by the release commands."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = ROOT / "pyproject.toml"
INIT = ROOT / "nai_security" / "__init__.py"
UPGRADING = ROOT / "wiki" / "Upgrading.md"
UPGRADING_DIR = ROOT / "wiki" / "upgrading"
DEP_TESTS = ROOT / "tests" / "test_dependency_imports.py"
DIST = ROOT / "dist"
VENV_PYTHON = ROOT / ".venv" / "bin" / "python"
VENV_PYTEST = ROOT / ".venv" / "bin" / "pytest"
VENV_TWINE = ROOT / ".venv" / "bin" / "twine"

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:(?:a|b|rc)\d+)?$")


def python_bin() -> str:
    if VENV_PYTHON.exists():
        return str(VENV_PYTHON)
    return sys.executable


def release_env_file() -> Path:
    """The credentials file the Makefile passes (RELEASE_ENV); a folder means the .env inside it."""
    if "NAI_RELEASE_ENV_FILE" not in os.environ:
        raise SystemExit("NAI_RELEASE_ENV_FILE is not set: run the release through make, which passes RELEASE_ENV.")
    path = ROOT / os.environ["NAI_RELEASE_ENV_FILE"]
    path = path / ".env" if path.is_dir() else path
    if not path.is_file():
        raise SystemExit(f"Release env file not found: {path}")
    return path


def load_dotenv() -> None:
    for line in release_env_file().read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def ask(prompt: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default is not None else ""
    raw = input(f"{prompt}{suffix}: ").strip()
    if not raw and default is not None:
        return default
    return raw


def ask_yes(prompt: str, default: bool = True) -> bool:
    hint = "Y/n" if default else "y/N"
    raw = ask(f"{prompt} ({hint})", "y" if default else "n").lower()
    if raw in {"", "y", "yes"}:
        return True
    if raw in {"n", "no"}:
        return False
    print("Please answer y or n.")
    return ask_yes(prompt, default=default)


def run(cmd: list[str], *, env: dict | None = None, check: bool = True) -> int:
    print("+", " ".join(cmd))
    completed = subprocess.run(cmd, cwd=ROOT, env=env, check=False)
    if check and completed.returncode != 0:
        raise SystemExit(completed.returncode)
    return completed.returncode


def current_version() -> str:
    text = PYPROJECT.read_text(encoding="utf-8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not match:
        raise SystemExit("Could not find version in pyproject.toml")
    return match.group(1)


def set_version(new_version: str) -> None:
    # pyproject.toml
    pyproject = PYPROJECT.read_text(encoding="utf-8")
    pyproject, n = re.subn(
        r'^version\s*=\s*"[^"]+"',
        f'version = "{new_version}"',
        pyproject,
        count=1,
        flags=re.MULTILINE,
    )
    if n != 1:
        raise SystemExit("Failed to update version in pyproject.toml")
    PYPROJECT.write_text(pyproject, encoding="utf-8", newline="\n")

    # nai_security/__init__.py
    init = INIT.read_text(encoding="utf-8")
    init, n = re.subn(
        r"^__version__\s*=\s*['\"][^'\"]+['\"]",
        f"__version__ = '{new_version}'",
        init,
        count=1,
        flags=re.MULTILINE,
    )
    if n != 1:
        raise SystemExit("Failed to update __version__ in nai_security/__init__.py")
    INIT.write_text(init, encoding="utf-8", newline="\n")

    # dependency contract test hard-coded expectation, if present
    if DEP_TESTS.exists():
        dep = DEP_TESTS.read_text(encoding="utf-8")
        dep2, n = re.subn(
            r'assert project\["version"\] == "[^"]+"',
            f'assert project["version"] == "{new_version}"',
            dep,
            count=1,
        )
        if n == 1:
            DEP_TESTS.write_text(dep2, encoding="utf-8", newline="\n")


def run_tests() -> None:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    run([str(VENV_PYTEST if VENV_PYTEST.exists() else "pytest"), "-q"], env=env)


def assert_publishable(name: str, version: str) -> None:
    import requests

    status = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True, check=True)
    if status.stdout.strip():
        raise SystemExit("Uncommitted changes. Commit them first, so the upload matches a commit.")
    response = requests.get(f"https://pypi.org/pypi/{name}/{version}/json", timeout=30)
    if response.status_code == 200:
        raise SystemExit(f"{name} {version} is already on PyPI. Bump the version first: make bump")
    if response.status_code != 404:
        raise SystemExit(f"Could not ask PyPI whether {name} {version} exists: HTTP {response.status_code}")


MAINTAINER_ONLY = frozenset({"check", "bump", "publish", "release", "build-pip"})


def require_terminal(command: str) -> None:
    """Versions and uploads are the maintainer's act: refuse a run with no person at an interactive terminal."""
    if command in MAINTAINER_ONLY and not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise SystemExit(
            f"'{command}' runs only from the maintainer's own terminal, never from a script, CI or an agent."
        )


def published_versions(name: str) -> str:
    """What is already out: the newest PyPI release and git tag, so the next version is chosen knowingly."""
    import requests

    try:
        pypi = requests.get(f"https://pypi.org/pypi/{name}/json", timeout=30).json()["info"]["version"]
    except (requests.RequestException, ValueError, KeyError):
        pypi = "unknown (PyPI unreachable)"
    tags = subprocess.run(
        ["git", "tag", "--sort=-v:refname"], cwd=ROOT, capture_output=True, text=True, check=False
    ).stdout.split()
    return f"Latest on PyPI: {pypi}\nLatest git tag: {tags[0] if tags else 'none'}"


def prepend_upgrade_notes(new_version: str, notes: str) -> Path:
    page = UPGRADING_DIR / f"{new_version}.md"
    page.parent.mkdir(parents=True, exist_ok=True)
    page.write_text(f"# Upgrading to {new_version}\n\n{notes.rstrip()}\n", encoding="utf-8", newline="\n")
    text = UPGRADING.read_text(encoding="utf-8")
    link = f"- [[{new_version}]]\n"
    idx = text.find("\n- [[") + 1
    text = text[:idx] + link + text[idx:] if idx else text.rstrip() + "\n\n" + link
    UPGRADING.write_text(text, encoding="utf-8", newline="\n")
    return page
