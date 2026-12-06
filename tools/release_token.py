"""The PyPI upload token: read from the release env file and proven against PyPI before any upload."""

from __future__ import annotations

import os

from release_env import load_dotenv, release_env_file
from release_version import package_name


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
