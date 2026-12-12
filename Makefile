# nai-security release automation
#
#   make check     Verify PYPI_TOKEN (from ../env/pip) against the PyPI API
#   make release   Syncs .venv, asks the version, then publishes to PyPI with ../env/pip
#   make bump      Interactive version bump only
#   make test      Run pytest
#   make migrate   Apply every migration to an empty in-memory database; a real one: run it in the project that installs this
#   make migrations      Fail when a model change has no migration yet
#   make makemigrations  Create the missing migration
#   make test-floors  Run pytest on Python 3.11 at the lowest declared versions
#   make build     Build sdist/wheel + twine check
#   make publish   API check, then upload current version to PyPI
#   make audit     pip-audit every locked package (all extras) against known vulnerabilities
#   make build-pip One command: sync venv, audit, test, build, upload the pyproject version to PyPI, tag it
#   make version   Show current version
#   make wiki      Publish wiki/*.md to GitHub Wiki
#   make docs      Build GitHub Pages site locally (MkDocs)

# PyPI credentials (PYPI_TOKEN) for check/publish/release/build-pip; a folder means the .env inside it.
export NAI_RELEASE_ENV_FILE := ../env/pip

PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest

.PHONY: help sync audit check release test test-floors migrate migrations makemigrations build build-pip publish version bump wiki docs docs-serve ensure-venv

help:
	@echo "Targets:"
	@echo "  make check     Verify PYPI_TOKEN from $(NAI_RELEASE_ENV_FILE) against the PyPI API"
	@echo "  make sync      Create or update .venv from uv.lock (uv sync --all-extras --locked)"
	@echo "  make audit     pip-audit every locked package; release and build-pip stop on a known vulnerability"
	@echo "  make release   Sync .venv, then interactive release: version prompt, tests, build, git tag/push, PyPI upload"
	@echo "  make bump      Interactive version bump only"
	@echo "  make test      Run full pytest suite"
	@echo "  make migrate   Apply every migration to an empty in-memory database"
	@echo "  make migrations      Fail when a model change has no migration yet"
	@echo "  make makemigrations  Create the missing migration"
	@echo "  make test-floors  Run pytest on Python 3.11 at the lowest declared versions"
	@echo "  make build     Build sdist/wheel and run twine check"
	@echo "  make publish   Verify API token, then upload current version to PyPI"
	@echo "  make build-pip Sync venv, audit, test, build, upload the pyproject version to PyPI, tag it"
	@echo "  make wiki      Publish wiki/*.md pages to GitHub Wiki"
	@echo "  make docs      Prepare wiki + build MkDocs site/ locally"
	@echo "  make version   Print current version"

sync:
	uv sync --all-extras --locked

# pip-audit cannot read uv.lock, so it audits the hash-pinned export of it (kept inside the ignored .venv).
audit: ensure-venv
	uv export -q --frozen --all-extras --no-emit-project --format requirements-txt -o .venv/audit-requirements.txt
	.venv/bin/pip-audit -r .venv/audit-requirements.txt --require-hashes --disable-pip --progress-spinner off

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
	PYTHONPATH=. $(PYTEST) -q --ds=tests.allauth.settings tests/allauth

migrate: ensure-venv
	@$(PYTHON) -m django migrate --settings=tests.settings
	@echo "Checked on an empty in-memory database. To update a real one, run in the project that installs nai-security:"
	@echo "  make migrate a=nai_security"

migrations: ensure-venv
	@$(PYTHON) -m django makemigrations nai_security --check --dry-run --settings=tests.settings

makemigrations: ensure-venv
	@$(PYTHON) -m django makemigrations nai_security --settings=tests.settings

test-floors:
	uv venv -q --python 3.11 .venv-floors
	uv pip install -q --python .venv-floors/bin/python --resolution lowest-direct -e '.[all,celery,dev,pq,dns,psl]'
	PYTHONPATH=. .venv-floors/bin/pytest -q
	PYTHONPATH=. .venv-floors/bin/pytest -q --ds=tests.allauth.settings tests/allauth

build: ensure-venv
	@$(PYTHON) tools/release.py build

# Refuses a dirty tree or a version already on PyPI before any network upload.
build-pip: sync audit
	@$(PYTHON) tools/release.py build-pip

# Always verify API token before upload.
publish: check
	@$(PYTHON) tools/release.py publish

# Syncs .venv from uv.lock first, then checks the token before any prompt.
release: sync check audit
	@$(PYTHON) tools/release.py release

wiki: ensure-venv
	@$(PYTHON) tools/publish_wiki.py

docs: ensure-venv
	@$(PYTHON) tools/prepare_docs.py
	@$(PYTHON) -m mkdocs build --strict

docs-serve: ensure-venv
	@$(PYTHON) tools/prepare_docs.py
	@$(PYTHON) -m mkdocs serve
