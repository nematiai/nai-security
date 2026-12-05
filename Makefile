# nai-security release automation
#
#   make check     Verify .env PYPI_TOKEN against PyPI API (runs first)
#   make release   Interactive full release (API check first, then prompts)
#   make bump      Interactive version bump only
#   make test      Run pytest
#   make test-floors  Run pytest on Python 3.11 at the lowest declared versions
#   make build     Build sdist/wheel + twine check
#   make publish   API check, then upload current version to PyPI
#   make build-pip One command: sync venv, test, build, upload the pyproject version to PyPI, tag it
#   make version   Show current version
#   make wiki      Publish wiki/*.md to GitHub Wiki
#   make docs      Build GitHub Pages site locally (MkDocs)

PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest

.PHONY: help check release test test-floors build build-pip publish version bump wiki docs docs-serve ensure-venv

help:
	@echo "Targets:"
	@echo "  make check     Verify PYPI_TOKEN in .env against PyPI API"
	@echo "  make release   Interactive release (API check first, then version prompts)"
	@echo "  make bump      Interactive version bump only"
	@echo "  make test      Run full pytest suite"
	@echo "  make test-floors  Run pytest on Python 3.11 at the lowest declared versions"
	@echo "  make build     Build sdist/wheel and run twine check"
	@echo "  make publish   Verify API token, then upload current version to PyPI"
	@echo "  make build-pip Sync venv, test, build, upload the pyproject version to PyPI, tag it"
	@echo "  make wiki      Publish wiki/*.md pages to GitHub Wiki"
	@echo "  make docs      Prepare wiki + build MkDocs site/ locally"
	@echo "  make version   Print current version"

ensure-venv:
	@if [ ! -x "$(PYTHON)" ]; then \
		echo "Missing $(PYTHON). Create venv first:"; \
		echo "  uv sync --all-extras"; \
		exit 1; \
	fi

check: ensure-venv
	@$(PYTHON) tools/release.py check

version: ensure-venv
	@$(PYTHON) tools/release.py version

bump: ensure-venv
	@$(PYTHON) tools/release.py bump

test: ensure-venv
	PYTHONPATH=. $(PYTEST) -q

test-floors:
	uv venv -q --python 3.11 .venv-floors
	uv pip install -q --python .venv-floors/bin/python --resolution lowest-direct -e '.[all,celery,dev,pq]'
	PYTHONPATH=. .venv-floors/bin/pytest -q

build: ensure-venv
	@$(PYTHON) tools/release.py build

# Refuses a dirty tree or a version already on PyPI before any network upload.
build-pip:
	uv sync -q --all-extras --frozen
	@$(PYTHON) tools/release.py build-pip

# Always verify API token before upload.
publish: check
	@$(PYTHON) tools/release.py publish

# Release flow verifies token first inside tools/release.py when PyPI upload is selected.
# Still run make check up front so bad tokens fail before interactive prompts.
release: check
	@$(PYTHON) tools/release.py release

wiki: ensure-venv
	@$(PYTHON) tools/publish_wiki.py

docs: ensure-venv
	@$(PYTHON) tools/prepare_docs.py
	@$(PYTHON) -m mkdocs build --strict

docs-serve: ensure-venv
	@$(PYTHON) tools/prepare_docs.py
	@$(PYTHON) -m mkdocs serve
