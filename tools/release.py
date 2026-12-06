#!/usr/bin/env python3
"""Interactive release helper for nai-security.

Prompts for version and release options, then optionally:
bump versions, run tests, build, git commit/tag/push, upload to PyPI.
"""

from __future__ import annotations

import os
import sys

from release_env import (
    ROOT,
    VERSION_RE,
    ask,
    ask_yes,
    assert_publishable,
    current_version,
    prepend_upgrade_notes,
    published_versions,
    require_terminal,
    run_tests,
    set_version,
)
from release_publish import (
    build_and_publish,
    build_artifacts,
    git_release,
    package_name,
    publish_pypi,
    verify_pypi_token,
)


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

    upgrade_notes = ""
    if ask_yes(f"Add upgrade notes as wiki/upgrading/{new_version}.md?", default=True):
        print("Enter upgrade notes. End with an empty line:")
        lines: list[str] = []
        while True:
            line = input()
            if line == "":
                break
            lines.append(line)
        upgrade_notes = "\n".join(lines).strip()
        if not upgrade_notes:
            upgrade_notes = "**Dependency / packaging release.**"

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
    if upgrade_notes:
        page = prepend_upgrade_notes(new_version, upgrade_notes)
        print(f"Wrote {page.relative_to(ROOT)} and linked it from wiki/Upgrading.md")

    if do_tests:
        run_tests()

    if do_build:
        build_artifacts()

    if do_git:
        msg = ask(
            "Commit message",
            default=f"chore: release {new_version}",
        )
        git_release(new_version, msg)

    if do_pypi:
        # Re-check immediately before upload in case .env changed mid-run.
        verify_pypi_token()
        publish_pypi()
        print(f"Published nai-security=={new_version} to PyPI")

    print("\nDone.")


def main(argv: list[str] | None = None) -> None:
    os.chdir(ROOT)
    args = list(sys.argv[1:] if argv is None else argv)
    cmd = args[0] if args else "release"
    require_terminal(cmd)

    if cmd in {"-h", "--help", "help"}:
        print("Usage: python tools/release.py [check|release|bump|publish|build|build-pip|version]")
        return
    if cmd == "version":
        print(current_version())
        return
    if cmd == "check":
        verify_pypi_token()
        return
    if cmd == "bump":
        cmd_bump_only()
        return
    if cmd == "build":
        build_artifacts()
        return
    if cmd == "publish":
        # verify_pypi_token() runs inside publish_pypi() first
        publish_pypi()
        return
    if cmd == "release":
        cmd_release()
        return
    if cmd == "build-pip":
        build_and_publish()
        return
    raise SystemExit(f"Unknown command: {cmd}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nAborted.")
        raise SystemExit(130)
