"""The package name and version, read from and written to the files that carry them."""

from __future__ import annotations

import re

from release_env import DEP_TESTS, INIT, LOCK, PYPROJECT

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:(?:a|b|rc)\d+)?$")


def package_name() -> str:
    text = PYPROJECT.read_text(encoding="utf-8")
    match = re.search(r'^name\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not match:
        raise SystemExit("Could not find package name in pyproject.toml")
    return match.group(1)


def current_version() -> str:
    text = PYPROJECT.read_text(encoding="utf-8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not match:
        raise SystemExit("Could not find version in pyproject.toml")
    return match.group(1)


def lock_with_version(lock: str, name: str, version: str) -> str:
    """uv.lock records the project's own version; a bump must change it or `uv lock --check` fails."""
    pattern = rf'(\[\[package\]\]\nname = "{re.escape(name)}"\nversion = ")[^"]+(")'
    updated, n = re.subn(pattern, rf"\g<1>{version}\g<2>", lock, count=1)
    if n != 1:
        raise SystemExit(f"Could not find {name} in uv.lock")
    return updated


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

    if LOCK.exists():
        LOCK.write_text(
            lock_with_version(LOCK.read_text(encoding="utf-8"), package_name(), new_version),
            encoding="utf-8",
            newline="\n",
        )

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
