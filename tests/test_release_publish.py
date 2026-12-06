import importlib
import sys

import pytest

from tools import release_env


@pytest.fixture
def publish(monkeypatch):
    monkeypatch.syspath_prepend(str(release_env.ROOT / "tools"))
    module = importlib.import_module("release_publish")
    calls = []
    monkeypatch.setattr(module, "run", lambda cmd, **kw: calls.append(cmd) or 0)
    monkeypatch.setattr(module.shutil, "which", lambda name: f"/usr/bin/{name}")
    module.calls = calls
    yield module
    sys.modules.pop("release_publish", None)


def test_a_github_release_is_created_from_the_pushed_tag(publish):
    publish.github_release("v3.0.1")
    assert publish.calls == [["gh", "release", "create", "v3.0.1", "--verify-tag", "--notes-from-tag"]]


def test_a_failed_github_release_prints_the_command_and_does_not_stop(publish, monkeypatch, capsys):
    monkeypatch.setattr(publish, "run", lambda cmd, **kw: 1)
    publish.github_release("v3.0.1")
    assert "gh release create v3.0.1 --verify-tag --notes-from-tag" in capsys.readouterr().out


def test_without_gh_the_release_step_is_only_printed(publish, monkeypatch, capsys):
    monkeypatch.setattr(publish.shutil, "which", lambda name: None)
    publish.github_release("v3.0.1")
    assert publish.calls == []
    assert "GitHub release not created" in capsys.readouterr().out


def test_twine_check_fails_on_warnings(publish, monkeypatch, tmp_path):
    (tmp_path / "nai_security-9.9.9-py3-none-any.whl").write_bytes(b"")
    monkeypatch.setattr(publish, "DIST", tmp_path)
    monkeypatch.setattr(publish, "current_version", lambda: "9.9.9")
    publish.build_artifacts()
    assert publish.calls[-1][1:3] == ["check", "--strict"]


def test_build_pip_creates_the_github_release_after_the_upload(publish, monkeypatch, tmp_path):
    steps = []
    monkeypatch.setattr(publish, "DIST", tmp_path)
    monkeypatch.setattr(publish, "current_version", lambda: "9.9.9")
    for name in ("assert_publishable", "verify_pypi_token", "run_tests", "build_artifacts"):
        monkeypatch.setattr(publish, name, lambda *a: None)
    monkeypatch.setattr(publish, "publish_pypi", lambda: steps.append("pypi"))
    monkeypatch.setattr(publish, "github_release", lambda tag: steps.append(tag))
    publish.build_and_publish()
    assert steps == ["pypi", "v9.9.9"]
