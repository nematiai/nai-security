"""Questions the release commands ask the maintainer at the terminal."""

from __future__ import annotations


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


def ask_upgrade_notes(new_version: str) -> str:
    """Notes typed up to an empty line; "" when the maintainer declines to add any."""
    if not ask_yes(f"Add upgrade notes as wiki/upgrading/{new_version}.md?", default=True):
        return ""
    print("Enter upgrade notes. End with an empty line:")
    return "\n".join(iter(input, "")).strip() or "**Dependency / packaging release.**"
