"""Contract tests: the installed dependencies satisfy the declared version floors."""

from __future__ import annotations

import importlib.metadata

import pytest
from packaging.requirements import Requirement
from packaging.version import Version


def _installed_version(dist_name: str) -> Version:
    return Version(importlib.metadata.version(dist_name))


def _requirement_satisfied(req_str: str) -> tuple[bool, str]:
    req = Requirement(req_str)
    try:
        installed = _installed_version(req.name)
    except importlib.metadata.PackageNotFoundError:
        return False, f"{req.name} is not installed"
    if req.specifier and installed not in req.specifier:
        return False, f"{req.name}=={installed} does not satisfy {req}"
    return True, f"{req.name}=={installed} satisfies {req}"


class TestInstalledDependencyVersions:
    @pytest.mark.parametrize(
        "req_str",
        [
            "django>=5.2.18,<7",
            "geoip2>=5.0,<6",
            "requests>=2.33.0,<3",
        ],
    )
    def test_core_requirement_installed(self, req_str):
        ok, detail = _requirement_satisfied(req_str)
        assert ok, detail

    @pytest.mark.parametrize(
        "req_str",
        [
            "django-axes>=8.3.1,<10",
            "django-import-export>=4.4.6,<5",
            "tablib>=3.10.0",
            "django-unfold>=0.90,<1",
            "redis>=7.4.0,<9",
        ],
    )
    def test_optional_requirement_installed_in_test_env(self, req_str):
        ok, detail = _requirement_satisfied(req_str)
        assert ok, detail
