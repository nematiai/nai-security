import importlib
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from nai_security import _celery, tasks

ROOT = Path(__file__).resolve().parents[1]
MODULES = ['nai_security.tasks_response', 'nai_security.tasks_extra', 'nai_security.tasks']


@pytest.mark.parametrize('module', MODULES)
def test_each_task_module_imports_first_in_a_fresh_process(module):
    code = f"import django; django.setup(); import {module}"
    env = {**os.environ, 'DJANGO_SETTINGS_MODULE': 'tests.settings'}
    command = [sys.executable, '-c', code]
    result = subprocess.run(command, check=False, cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


def test_the_shim_stays_importable_from_tasks():
    assert tasks.shared_task is _celery.shared_task
    assert tasks.passthrough_task is _celery.passthrough_task


def test_the_shim_falls_back_without_celery():
    original = dict(vars(_celery))
    try:
        with patch.dict(sys.modules, {'celery': None}):
            reloaded = importlib.reload(_celery)
            assert reloaded.shared_task is reloaded.passthrough_task
    finally:
        vars(_celery).clear()
        vars(_celery).update(original)
