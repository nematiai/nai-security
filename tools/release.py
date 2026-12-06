#!/usr/bin/env python3
"""Interactive release helper for nai-security.

Prompts for version and release options, then optionally:
bump versions, run tests, build, git commit/tag/push, upload to PyPI.
"""

from __future__ import annotations

import datetime
import os
import sys

from release_env import (
    ROOT,
    assert_publishable,
    prepend_upgrade_notes,
    published_versions,
    require_terminal,
    run_tests,
    stamp_changelog,
)
from release_prompts import ask, ask_upgrade_notes, ask_yes
from release_publish import build_and_publish, build_artifacts, git_release, github_release, publish_pypi
from release_token import verify_pypi_token
from release_version import VERSION_RE, current_version, package_name, set_version

USAGE = "Usage: python tools/release.py [check|release|bump|publish|build|build-pip|version]"


def cmd_bump_only() -> None:
    current = current_version()
    print(f"Current version: {current}")
    new_version = ask("New version (semver X.Y.Z)")
    if not VERSION_RE.match(new_version):
        raise SystemExit(f"Invalid version format: {new_version}")
    if not ask_yes(f"Write version files to {new_version}?", default=True):
        raise SystemExit("Aborted.")
    set_version(new_version)
    print(f"Updated version to {new_version}")


def cmd_release() -> None:
    current = current_version()
    print(f"Current version in pyproject.toml: {current}")
    print(published_versions(package_name()))
    new_version = ask("Version to publish (semver X.Y.Z)", default="")
    if not new_version:
        raise SystemExit("Version is required.")
    if not VERSION_RE.match(new_version):
        raise SystemExit(f"Invalid version format: {new_version}")
    assert_publishable(package_name(), new_version)
    print("Release checklist will ask before each major step.\n")

    print("--- PyPI API check ---")
    do_pypi = ask_yes("Upload to PyPI in this release?", default=True)
    if do_pypi:
        verify_pypi_token()
    else:
        print("Skipping PyPI token check (no upload requested).")
    print()

    if new_version == current:
        if not ask_yes(f"Version is already {current}. Continue without bump?", default=False):
            raise SystemExit("Aborted.")
        do_bump = False
    else:
        do_bump = ask_yes(f"Update version files to {new_version}?", default=True)

    upgrade_notes = ask_upgrade_notes(new_version)

    do_tests = ask_yes("Run full pytest suite?", default=True)
    do_build = ask_yes("Build sdist/wheel and twine check?", default=True)
    do_git = ask_yes("Create git commit + tag?", default=True)

    print("\n--- Plan ---")
    print(f"version: {current} -> {new_version}")
    print(f"bump files: {do_bump}")
    print(f"upgrade notes: {bool(upgrade_notes)}")
    print(f"tests: {do_tests}")
    print(f"build: {do_build}")
    print(f"git: {do_git}")
    print(f"pypi: {do_pypi}")
    if not ask_yes("Proceed?", default=True):
        raise SystemExit("Aborted.")

    if do_bump:
        set_version(new_version)
        print(f"Updated version to {new_version}")
        if stamp_changelog(new_version, datetime.date.today().isoformat()):
            print(f"Dated the Unreleased changelog section as {new_version}")
    if upgrade_notes:
        page = prepend_upgrade_notes(new_version, upgrade_notes)
        print(f"Wrote {page.relative_to(ROOT)} and linked it from wiki/Upgrading.md")

    if do_tests:
        run_tests()

    if do_build:
        build_artifacts()

    pushed = False
    if do_git:
        msg = ask(
            "Commit message",
            default=f"chore: release {new_version}",
        )
        pushed = git_release(new_version, msg)

    if do_pypi:
        # Re-check immediately before upload in case .env changed mid-run.
        verify_pypi_token()
        publish_pypi()
        print(f"Published nai-security=={new_version} to PyPI")
    if pushed:
        github_release(f"v{new_version}")

    print("\nDone.")


def main(argv: list[str] | None = None) -> None:
    os.chdir(ROOT)
    args = list(sys.argv[1:] if argv is None else argv)
    cmd = args[0] if args else "release"
    require_terminal(cmd)

    commands = {
        **dict.fromkeys(("-h", "--help", "help"), lambda: print(USAGE)),
        "version": lambda: print(current_version()),
        "check": verify_pypi_token,
        "bump": cmd_bump_only,
        "build": build_artifacts,
        "publish": publish_pypi,
        "release": cmd_release,
        "build-pip": build_and_publish,
    }
    if cmd not in commands:
        raise SystemExit(f"Unknown command: {cmd}")
    commands[cmd]()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nAborted.")
        raise SystemExit(130)
