"""Every setting is required: the package reads exactly SPEC and never falls back to a default."""

import ast
import re
from pathlib import Path

from django.test import SimpleTestCase

import nai_security
from nai_security.conf import SPEC

PACKAGE = Path(nai_security.__file__).parent
NAME = re.compile(r'NAI_SECURITY_[A-Z0-9_]+')
SETTINGS = {'settings', 'django_settings'}
HOST_SETTING_LOOPS = {'checks_files.py', 'checks_hardening.py', 'checks_jwt.py'}


def _trees(root=PACKAGE):
    for path in sorted(root.rglob('*.py')):
        if 'migrations' not in path.parts:
            yield path, ast.parse(path.read_text())


def settings_read(root=PACKAGE) -> set[str]:
    """Every SPEC-style name the package reads: settings.X, or a literal name handed to getattr."""
    names = set()
    for path, tree in _trees(root):
        if path.name == 'conf.py':
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in SETTINGS:
                if NAME.fullmatch(node.attr) or node.attr == 'GEOIP_PATH':
                    names.add(node.attr)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and NAME.fullmatch(node.value):
                names.add(node.value)
    return names


def fallback_reads(root=PACKAGE) -> list[str]:
    """getattr(settings, <name>, <default>) on a package setting, or on a computed name outside the host loops."""
    found = []
    for path, tree in _trees(root):
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'getattr'):
                continue
            target, name = node.args[0], node.args[1]
            if len(node.args) < 3 or not (isinstance(target, ast.Name) and target.id in SETTINGS):
                continue
            ours = name.value in SPEC if isinstance(name, ast.Constant) else path.name not in HOST_SETTING_LOOPS
            if ours:
                found.append(f"{path.relative_to(root)}:{node.lineno}")
    return found


class SourceContractTest(SimpleTestCase):
    def test_spec_is_exactly_the_settings_the_package_reads(self):
        self.assertEqual(settings_read(), set(SPEC))

    def test_no_setting_is_read_with_a_fallback(self):
        self.assertEqual(fallback_reads(), [])
