"""Every setting is required: nothing in the package may fall back to a default, and startup refuses a gap."""

import ast
import json
import re
from pathlib import Path
from types import SimpleNamespace

from django.apps import apps
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.test import SimpleTestCase, override_settings

import nai_security
from nai_security.conf import (
    RISK_POINT_NAMES,
    SPEC,
    csv,
    from_environ,
    int_csv,
    json_object,
    missing,
    validate,
)

PACKAGE = Path(nai_security.__file__).parent
NAME = re.compile(r'NAI_SECURITY_[A-Z0-9_]+')
SETTINGS = {'settings', 'django_settings'}
HOST_SETTING_LOOPS = {'checks_files.py', 'checks_hardening.py', 'checks_jwt.py'}
SAMPLE = {int: '5', float: '2.5', str: '', csv: 'a, b,,', int_csv: '1, 2', json_object: '{}'}


def _env(**overrides):
    env = {name: SAMPLE[parse] for name, parse in SPEC.items()}
    env['NAI_SECURITY_RISK_POINTS'] = json.dumps(dict.fromkeys(RISK_POINT_NAMES, 10))
    return {**env, **overrides}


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


class ValidateTest(SimpleTestCase):
    def test_nothing_set_names_every_key(self):
        with self.assertRaises(ImproperlyConfigured) as ctx:
            validate(SimpleNamespace())
        for name in SPEC:
            self.assertIn(name, str(ctx.exception))
        self.assertEqual(missing(SimpleNamespace()), list(SPEC))

    def test_django_settings_without_every_key_refuse(self):
        with override_settings():
            for name in SPEC:
                delattr(settings, name)
            self.assertEqual(missing(), list(SPEC))
            with self.assertRaises(ImproperlyConfigured) as ctx:
                validate()
        for name in SPEC:
            self.assertIn(name, str(ctx.exception))

    def test_startup_refuses_one_missing_key(self):
        with override_settings():
            delattr(settings, 'NAI_SECURITY_IPV6_PREFIX')
            with self.assertRaisesMessage(ImproperlyConfigured, 'missing NAI_SECURITY_IPV6_PREFIX'):
                apps.get_app_config('nai_security').ready()

    def test_the_test_settings_are_complete(self):
        self.assertEqual(missing(), [])
        validate()

    def test_risk_points_must_cover_every_builtin_signal(self):
        points = dict(settings.NAI_SECURITY_RISK_POINTS)
        del points['captcha_failures']
        points['signup_burst'] = '30'
        with override_settings(NAI_SECURITY_RISK_POINTS=points), self.assertRaises(ImproperlyConfigured) as ctx:
            validate()
        self.assertIn('captcha_failures', str(ctx.exception))
        self.assertIn('signup_burst', str(ctx.exception))

    def test_a_bare_string_list_is_refused_unless_it_means_one_entry(self):
        refused = (('NAI_SECURITY_EXEMPT_PATHS', '/health/', 'str'), ('NAI_SECURITY_SECURITY_TXT', [], 'list'))
        for name, value, kind in refused:
            with (
                self.subTest(name),
                override_settings(**{name: value}),
                self.assertRaisesMessage(ImproperlyConfigured, f'{name} cannot be a {kind}'),
            ):
                validate()
        with override_settings(NAI_SECURITY_APPROVED_PROXIES='10.0.0.1', NAI_SECURITY_CAPTCHA_HOSTNAMES='a.example'):
            validate()


class FromEnvironTest(SimpleTestCase):
    def test_empty_environment_names_every_key(self):
        with self.assertRaises(ImproperlyConfigured) as ctx:
            from_environ({})
        for name in SPEC:
            self.assertIn(name, str(ctx.exception))

    def test_one_missing_key_is_never_filled_in(self):
        env = _env()
        del env['NAI_SECURITY_EDGE_BATCH']
        with self.assertRaisesMessage(ImproperlyConfigured, 'missing NAI_SECURITY_EDGE_BATCH'):
            from_environ(env)

    def test_a_complete_environment_parses_and_validates(self):
        values = from_environ(_env())
        self.assertEqual(set(values), set(SPEC))
        self.assertEqual(values['NAI_SECURITY_EDGE_BATCH'], 5)
        self.assertEqual(values['NAI_SECURITY_PWNED_TIMEOUT'], 2.5)
        self.assertEqual(values['NAI_SECURITY_TELEGRAM_BOT_TOKEN'], '')
        self.assertEqual(values['NAI_SECURITY_EXEMPT_PATHS'], ('a', 'b'))
        self.assertEqual(values['NAI_SECURITY_HOSTING_ASNS'], (1, 2))
        self.assertEqual(values['NAI_SECURITY_SECURITY_TXT'], {})
        validate(SimpleNamespace(**values))

    def test_parsers(self):
        self.assertEqual(csv(''), ())
        self.assertEqual(csv(' /a/ ,, /b* '), ('/a/', '/b*'))
        self.assertEqual(int_csv('16509,8075'), (16509, 8075))
        self.assertEqual(json_object('{"Contact": ["mailto:a@ex.com"]}'), {'Contact': ['mailto:a@ex.com']})
        for parse, bad in ((int_csv, '1,x'), (json_object, '[1]'), (json_object, '{oops'), (json_object, '')):
            with self.subTest(parse=parse.__name__, value=bad), self.assertRaises((TypeError, ValueError)):
                parse(bad)

    def test_an_unparseable_value_names_the_key_never_the_value(self):
        env = _env(NAI_SECURITY_TRUST_PROXY_HEADERS='true', NAI_SECURITY_RISK_POINTS='{sekrit',
                   NAI_SECURITY_MX_TIMEOUT='hush')  # fmt: skip
        with self.assertRaises(ImproperlyConfigured) as ctx:
            from_environ(env)
        message = str(ctx.exception)
        self.assertIn('NAI_SECURITY_TRUST_PROXY_HEADERS is not a valid int', message)
        self.assertIn('NAI_SECURITY_RISK_POINTS is not a valid json_object', message)
        self.assertIn('NAI_SECURITY_MX_TIMEOUT is not a valid float', message)
        self.assertNotIn('sekrit', message)
        self.assertNotIn('hush', message)
        self.assertIsNone(ctx.exception.__context__)


class SourceContractTest(SimpleTestCase):
    def test_spec_is_exactly_the_settings_the_package_reads(self):
        self.assertEqual(settings_read(), set(SPEC))

    def test_no_setting_is_read_with_a_fallback(self):
        self.assertEqual(fallback_reads(), [])
