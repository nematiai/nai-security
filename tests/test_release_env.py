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
