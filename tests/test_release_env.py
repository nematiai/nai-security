import pytest

from tools import release_env


def _point_at(tmp_path, monkeypatch, index_text):
    index = tmp_path / "Upgrading.md"
    index.write_text(index_text, encoding="utf-8")
    monkeypatch.setattr(release_env, "UPGRADING", index)
    monkeypatch.setattr(release_env, "UPGRADING_DIR", tmp_path / "upgrading")
    return index


def test_upgrade_notes_get_their_own_page_linked_above_the_newest(tmp_path, monkeypatch):
    index = _point_at(tmp_path, monkeypatch, "# Upgrading\n\nIntro.\n\n- [[2.0.0]]\n\n## After every upgrade\n")

    page = release_env.prepend_upgrade_notes("2.1.0", "New.\n")

    assert page == tmp_path / "upgrading" / "2.1.0.md"
    assert page.read_text(encoding="utf-8") == "# Upgrading to 2.1.0\n\nNew.\n"
    text = index.read_text(encoding="utf-8")
    assert text.index("- [[2.1.0]]\n") < text.index("- [[2.0.0]]")
    assert text.startswith("# Upgrading\n\nIntro.")


def test_upgrade_notes_start_the_list_when_none_exists(tmp_path, monkeypatch):
    index = _point_at(tmp_path, monkeypatch, "# Upgrading\n")

    release_env.prepend_upgrade_notes("1.0.0", "First.")

    assert index.read_text(encoding="utf-8") == "# Upgrading\n\n- [[1.0.0]]\n"
    assert (tmp_path / "upgrading" / "1.0.0.md").read_text(encoding="utf-8") == "# Upgrading to 1.0.0\n\nFirst.\n"


class _Response:
    def __init__(self, status_code):
        self.status_code = status_code


def _publishable(monkeypatch, git_status, pypi_status):
    completed = type("Completed", (), {"stdout": git_status})
    monkeypatch.setattr(release_env.subprocess, "run", lambda *a, **k: completed)
    monkeypatch.setattr("requests.get", lambda *a, **k: _Response(pypi_status))
    release_env.assert_publishable("nai-security", "9.9.9")


def test_publish_refuses_uncommitted_changes(monkeypatch):
    with pytest.raises(SystemExit, match="Uncommitted changes"):
        _publishable(monkeypatch, " M nai_security/signals.py\n", 404)


def test_publish_refuses_a_version_already_on_pypi(monkeypatch):
    with pytest.raises(SystemExit, match="already on PyPI"):
        _publishable(monkeypatch, "", 200)


def test_publish_stops_when_pypi_cannot_be_asked(monkeypatch):
    with pytest.raises(SystemExit, match="HTTP 503"):
        _publishable(monkeypatch, "", 503)


def test_publish_allows_a_clean_tree_and_a_new_version(monkeypatch):
    _publishable(monkeypatch, "", 404)


def test_a_folder_means_the_env_file_inside_it(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("NAI_TEST_RELEASE_KEY='from-file'\n", encoding="utf-8")
    monkeypatch.setenv("NAI_RELEASE_ENV_FILE", str(tmp_path))
    monkeypatch.delenv("NAI_TEST_RELEASE_KEY", raising=False)
    release_env.load_dotenv()
    assert release_env.os.environ.pop("NAI_TEST_RELEASE_KEY") == "from-file"


def test_a_missing_env_file_stops_the_release(tmp_path, monkeypatch):
    monkeypatch.setenv("NAI_RELEASE_ENV_FILE", str(tmp_path / "nowhere"))
    with pytest.raises(SystemExit, match="Release env file not found"):
        release_env.load_dotenv()


def test_the_release_needs_the_env_file_setting(monkeypatch):
    monkeypatch.delenv("NAI_RELEASE_ENV_FILE", raising=False)
    with pytest.raises(SystemExit, match="NAI_RELEASE_ENV_FILE is not set"):
        release_env.load_dotenv()


class _Json:
    def __init__(self, payload):
        self.payload = payload

    def json(self):
        return self.payload


def test_the_release_prompt_shows_what_is_already_published(monkeypatch):
    monkeypatch.setattr("requests.get", lambda *a, **k: _Json({"info": {"version": "2.3.0"}}))
    completed = type("Completed", (), {"stdout": "v2.3.0\nv2.0.0\n"})
    monkeypatch.setattr(release_env.subprocess, "run", lambda *a, **k: completed)
    assert release_env.published_versions("nai-security") == "Latest on PyPI: 2.3.0\nLatest git tag: v2.3.0"


def test_an_unreachable_pypi_does_not_stop_the_prompt(monkeypatch):
    import requests

    def down(*args, **kwargs):
        raise requests.ConnectionError

    monkeypatch.setattr("requests.get", down)
    completed = type("Completed", (), {"stdout": ""})
    monkeypatch.setattr(release_env.subprocess, "run", lambda *a, **k: completed)
    assert "unknown" in release_env.published_versions("nai-security")


def test_publishing_refuses_a_run_without_a_person_at_a_terminal(monkeypatch):
    monkeypatch.setattr(release_env.sys.stdin, "isatty", lambda: False, raising=False)
    for command in ("release", "publish", "build-pip", "bump", "check"):
        with pytest.raises(SystemExit, match="maintainer's own terminal"):
            release_env.require_terminal(command)
    release_env.require_terminal("version")
    release_env.require_terminal("build")


def test_a_release_dates_the_unreleased_changelog_section(tmp_path, monkeypatch):
    log = tmp_path / "changelog.md"
    log.write_text("# Changelog\n\n## Unreleased\n\n**New things.** Details.\n\n## 2026-01-01\n", encoding="utf-8")
    monkeypatch.setattr(release_env, "CHANGELOG", log)
    assert release_env.stamp_changelog("3.1.0", "2026-12-24") is True
    assert "## 2026-12-24\n\n**3.1.0 — New things.**" in log.read_text(encoding="utf-8")
    assert release_env.stamp_changelog("3.1.1", "2026-12-25") is False


def test_a_version_bump_also_updates_the_lockfile(monkeypatch):
    monkeypatch.syspath_prepend(str(release_env.ROOT / "tools"))
    from release_version import lock_with_version

    lock = '[[package]]\nname = "other"\nversion = "1.0.0"\n\n[[package]]\nname = "nai-security"\nversion = "2.4.0"\n'
    bumped = lock_with_version(lock, "nai-security", "3.0.0")
    assert 'name = "nai-security"\nversion = "3.0.0"' in bumped
    assert 'name = "other"\nversion = "1.0.0"' in bumped
    with pytest.raises(SystemExit, match="Could not find"):
        lock_with_version(lock, "missing", "1.0.0")
