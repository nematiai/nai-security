"""manage.py check_endpoints: private pages closed, public ones open."""

from io import StringIO
from unittest import mock

import requests
from django.core.management import CommandError, call_command
from django.test import TestCase

from tests._access import AUD, TEAM
from tests._v240 import set_security

SITE = 'https://example.com'


class _Answer:
    def __init__(self, status, location=None):
        self.status_code, self.headers = status, {'Location': location} if location else {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class CheckEndpointsTest(TestCase):
    def run_check(self, answers, *args):
        out, asked = StringIO(), []

        def get(url, **kwargs):
            asked.append(url)
            answer = answers[url.removeprefix(SITE)]
            if isinstance(answer, Exception):
                raise answer
            return _Answer(*answer)

        with mock.patch('nai_security.management.commands.check_endpoints.requests.get', side_effect=get):
            try:
                call_command('check_endpoints', 'example.com', *args, '--pause=0', stdout=out, no_color=True)
            except CommandError as exc:
                return out.getvalue(), str(exc), asked
        return out.getvalue(), '', asked

    def verdict(self, flag, *answer):
        out, error, _ = self.run_check({'/x': answer[0] if isinstance(answer[0], Exception) else answer}, flag, '/x')
        return out.split(f'{SITE}/x  ')[1].split(' (')[0], bool(error)

    def test_private_pages(self):
        login = f'https://{TEAM}/cdn-cgi/access/login/example.com'
        cases = (
            ((302, login), 'protected by Cloudflare Access', False),
            ((403,), 'protected', False),
            ((404,), 'not found', False),
            ((200,), 'EXPOSED: anyone can open it', True),
            ((521,), 'DOWN', True),
            ((requests.ConnectTimeout(),), 'DOWN', True),
            ((302, 'https://elsewhere.example/'), 'redirects to another site', True),
            ((302, 'https://evilcloudflareaccess.com/'), 'redirects to another site', True),
        )
        for answer, why, wrong in cases:
            with self.subTest(answer):
                self.assertEqual(self.verdict('--private', *answer), (why, wrong))

    def test_public_pages(self):
        login = f'https://{TEAM}/cdn-cgi/access/login/example.com'
        cases = (
            ((200,), 'open', False),
            ((302, login), 'BLOCKED: clients cannot reach it', True),
            ((403,), 'REFUSED', True),
            ((404,), 'not found', True),
            ((502,), 'DOWN', True),
        )
        for answer, why, wrong in cases:
            with self.subTest(answer):
                self.assertEqual(self.verdict('--public', *answer), (why, wrong))

    def test_an_admin_that_redirects_to_its_own_login_page_is_exposed(self):
        answers = {'/admin/': (302, '/admin/login/'), '/admin/login/': (200,)}
        out, error, _ = self.run_check(answers, '--private', '/admin/')
        self.assertIn('EXPOSED', out)
        self.assertIn('1 of 1', error)

    def test_a_redirect_loop_ends(self):
        out, _, asked = self.run_check({'/a': (308, '/a/'), '/a/': (301, '/a')}, '--private', '/a')
        self.assertIn('redirects in a loop', out)
        self.assertLessEqual(len(asked), 5)

    def test_the_configured_private_paths_are_checked_too(self):
        set_security(private_paths='/docs/\n/*/hidden', access_team_domain=TEAM, access_audiences=AUD)
        _, error, asked = self.run_check({'/docs/': (403,), '/up': (200,)}, '--public', '/up')
        self.assertEqual((error, asked), ('', [f'{SITE}/docs/', f'{SITE}/up']))

    def test_nothing_to_check_is_an_error(self):
        self.assertIn('Nothing to check', self.run_check({})[1])
