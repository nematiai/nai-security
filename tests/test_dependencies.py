"""Contract tests for declared runtime dependencies and version floors."""

from __future__ import annotations

import importlib.metadata
import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = ROOT / "pyproject.toml"


def _load_project() -> dict:
    with PYPROJECT.open("rb") as fh:
        return tomllib.load(fh)["project"]


def _extra(name: str) -> Requirement:
    return Requirement(_load_project()["optional-dependencies"][name][0])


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


class TestPyprojectDependencyPins:
    def test_core_dependencies_are_declared(self):
        project = _load_project()
        names = {Requirement(r).name.lower() for r in project["dependencies"]}
        assert names == {"django", "geoip2", "requests"}

    def test_requests_is_a_core_dependency(self):
        """Regression: sync_services imports requests at runtime."""
        project = _load_project()
        reqs = [Requirement(r) for r in project["dependencies"]]
        requests_req = next((r for r in reqs if r.name.lower() == "requests"), None)
        assert requests_req is not None
        assert Version("2.33.0") in requests_req.specifier
        assert Version("2.32.4") not in requests_req.specifier
        assert Version("3.0") not in requests_req.specifier

    def test_django_floor_is_the_latest_52_security_release(self):
        project = _load_project()
        django = next(Requirement(r) for r in project["dependencies"] if Requirement(r).name == "django")
        assert Version("5.2.18") in django.specifier
        assert Version("5.2.17") not in django.specifier
        assert Version("7.0") not in django.specifier

    def test_django_releases_with_open_advisories_are_excluded(self):
        """OSV lists advisories for 6.0-6.0.7 and 6.1.0; 6.0.8 and 6.1.1 fix them."""
        django = next(Requirement(r) for r in _load_project()["dependencies"] if Requirement(r).name == "django")
        assert not any(Version(v) in django.specifier for v in ("6.0", "6.0.7", "6.1"))
        assert all(Version(v) in django.specifier for v in ("5.2.20", "6.0.8", "6.1.1"))

    def test_geoip2_major_is_capped(self):
        project = _load_project()
        geo = next(Requirement(r) for r in project["dependencies"] if Requirement(r).name == "geoip2")
        assert Version("5.0") in geo.specifier
        assert Version("6.0") not in geo.specifier

    def test_redis_is_an_extra_that_all_keeps(self):
        extras = _load_project()["optional-dependencies"]
        redis_req = _extra("redis")
        assert Version("7.4.0") in redis_req.specifier
        assert Version("7.3.0") not in redis_req.specifier
        assert Version("9.0") not in redis_req.specifier
        assert redis_req in [Requirement(r) for r in extras["all"]]

    def test_axes_optional_allows_9_below_10(self):
        axes = _extra("axes")
        assert axes.name == "django-axes"
        assert Version("8.3.1") in axes.specifier
        assert Version("9.1.0") in axes.specifier
        assert Version("10.0") not in axes.specifier

    def test_import_export_optional_is_v4(self):
        ie = _extra("import-export")
        assert Version("4.4.6") in ie.specifier
        assert Version("4.4.5") not in ie.specifier
        assert Version("4.3.1") not in ie.specifier
        assert Version("5.0") not in ie.specifier

    def test_unfold_floor_raised(self):
        unfold = _extra("unfold")
        assert Version("0.90") in unfold.specifier
        assert Version("0.10") not in unfold.specifier
        assert Version("1.0") not in unfold.specifier

    def test_django_61_and_python_314_classifiers(self):
        project = _load_project()
        assert "Framework :: Django :: 5.2" in project["classifiers"]
        assert "Framework :: Django :: 6.1" in project["classifiers"]
        assert "Framework :: Django :: 4.2" not in project["classifiers"]
        assert "Framework :: Django :: 5.0" not in project["classifiers"]
        assert "Programming Language :: Python :: 3.14" in project["classifiers"]

    def test_celery_optional_is_declared(self):
        celery = _extra("celery")
        assert celery.name == "celery"
        assert Version("5.6.0") in celery.specifier
        assert Version("5.5.3") not in celery.specifier
        assert Version("6.0") not in celery.specifier

    def test_pq_extra_floor_excludes_releases_with_known_advisories(self):
        """GHSA-g6cj-pr64-35w5 is fixed in cryptography 50.0.0."""
        pq = _extra("pq")
        assert pq.name == "cryptography"
        assert not pq.specifier.contains("49.0.0")
        assert pq.specifier.contains("50.0.0")

    def test_dns_extra_floor_excludes_releases_with_known_advisories(self):
        """GHSA-vvf4-9x63-8xvv is fixed in dnspython 2.9.2."""
        dns = _extra("dns")
        assert not dns.specifier.contains("2.9.1")
        assert dns.specifier.contains("2.9.2")
        assert not dns.specifier.contains("3.0.0")

    def test_no_extra_for_a_package_the_code_never_imports(self):
        extras = _load_project()["optional-dependencies"]
        assert "ratelimit" not in extras
        assert "django-ratelimit" not in {Requirement(r).name for r in extras["all"]}

    def test_uv_lock_covers_every_declared_dependency(self):
        with (ROOT / "uv.lock").open("rb") as fh:
            locked = {p["name"] for p in tomllib.load(fh)["package"]}
        project = _load_project()
        extras = [r for reqs in project["optional-dependencies"].values() for r in reqs]
        assert {canonicalize_name(Requirement(r).name) for r in project["dependencies"] + extras} <= locked

    def test_ruff_is_capped_to_one_minor(self):
        dev = {Requirement(r).name: Requirement(r) for r in _load_project()["optional-dependencies"]["dev"]}
        assert Version("0.17.0") in dev["ruff"].specifier
        assert Version("0.18.0") not in dev["ruff"].specifier

    def test_dev_extras_include_test_and_audit_tools(self):
        project = _load_project()
        names = {Requirement(r).name.lower() for r in project["optional-dependencies"]["dev"]}
        assert {"pytest-cov", "mypy", "pip-audit", "django-allauth"} <= names
        unused = {"hypothesis", "time-machine", "responses", "fakeredis", "model-bakery", "black", "pytest-xdist"}
        assert not unused & names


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
