"""Import-time contracts: the installed dependencies expose the APIs the package uses."""

from __future__ import annotations

import importlib.metadata
import re
import tomllib

from packaging.requirements import Requirement
from packaging.version import Version

from tests.test_dependencies import PYPROJECT, ROOT, _load_project


class TestRuntimeImportContracts:
    def test_requests_importable_for_sync_services(self):
        import requests

        assert hasattr(requests, "get")
        assert Version(requests.__version__) >= Version("2.33.0")

    def test_geoip2_reader_api_available(self):
        import geoip2.database
        from geoip2.models import Country

        assert hasattr(geoip2.database, "Reader")
        # geoip2 5.x replaced model.raw with to_dict()
        assert callable(getattr(Country, "to_dict", None))

    def test_redis_client_importable(self):
        import redis

        version = Version(getattr(redis, "__version__", importlib.metadata.version("redis")))
        assert version >= Version("7.4.0")
        assert version < Version("9.0")
        assert hasattr(redis, "Redis")

    def test_package_version_matches_pyproject(self):
        import nai_security

        project = _load_project()
        assert re.fullmatch(r"\d+\.\d+\.\d+", project["version"])
        assert project["version"] == "2.2.0"
        assert nai_security.__version__ == project["version"]

    def test_declared_license_ships_with_the_package(self):
        """`license = "MIT"` is a PEP 639 SPDX string: it needs a LICENSE file to
        distribute, and setuptools only accepts the SPDX form from 77.0.0."""
        with PYPROJECT.open("rb") as fh:
            build_requires = tomllib.load(fh)["build-system"]["requires"]

        assert _load_project()["license"] == "MIT"
        assert (ROOT / "LICENSE").read_text().startswith("MIT License")

        setuptools_req = next(Requirement(r) for r in build_requires if Requirement(r).name == "setuptools")
        assert Version("77.0.0") in setuptools_req.specifier
        assert Version("61.0") not in setuptools_req.specifier
