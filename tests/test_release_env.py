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
