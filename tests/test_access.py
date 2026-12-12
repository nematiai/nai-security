"""Private path matching and Cloudflare Access token checks."""

import time

import jwt
import requests
from django.test import RequestFactory, SimpleTestCase, TestCase

from nai_security.access import HEADER, Unavailable, is_private, token_claims
from nai_security.cache import cache
from tests._access import AUD, TEAM, serves, token
from tests._v240 import FakeResponse, cache_down


class PrivatePathTest(SimpleTestCase):
    def test_a_line_covers_itself_and_everything_below(self):
        for path in ('/staff', '/staff/', '/staff/users/1/', '/STAFF/', '//staff//', '/x/../staff/'):
            self.assertTrue(is_private('/staff/', path), path)
        for path in ('/', '/staffing', '/a/staff', '/staf'):
            self.assertFalse(is_private('/staff/', path), path)

    def test_a_star_matches_anything(self):
        paths = '/*/api/v1/docs_*\n/api/v1/openapi.json'
        for path in ('/auth/api/v1/docs_x/', '/a/b/api/v1/docs_x/openapi.json', '/api/v1/openapi.json'):
            self.assertTrue(is_private(paths, path), path)
        for path in ('/auth/api/v1/health/', '/api/v1/openapi.jsonx', '/api/v1/docs_x'):
            self.assertFalse(is_private(paths, path), path)

    def test_a_trailing_star_covers_the_parent_too(self):
        self.assertTrue(is_private('/staff/*', '/staff'))
        self.assertTrue(is_private('/*', '/anything/at/all'))

    def test_dot_segments_cannot_step_out_of_a_private_prefix(self):
        """Django hands '/staff/../x' to a catch-all under /staff/, though its normal form is '/x'."""
        self.assertTrue(is_private('/staff/', '/staff/../x'))

    def test_the_path_is_checked_with_and_without_the_script_name(self):
        self.assertTrue(is_private('/staff/', '/app/staff/', '/staff/'))

    def test_no_lines_means_nothing_is_private(self):
        self.assertFalse(is_private(' \n\n', '/staff/'))

    def test_a_long_hostile_path_is_matched_in_linear_time(self):
        started = time.perf_counter()
        is_private('/*a*a*a*a*b', '/' + 'a' * 8000)
        self.assertLess(time.perf_counter() - started, 0.5)


class TokenTest(TestCase):
    def setUp(self):
        cache.clear()

    def claims(self, value, team=TEAM, audiences=AUD):
        return token_claims(RequestFactory().get('/', headers={HEADER: value} if value else {}), team, audiences)

    def test_a_token_signed_by_the_team_passes(self):
        with serves('k0', 'k1') as get:
            self.assertEqual(self.claims(token())['email'], 'a@ex.com')
            self.assertIsNotNone(self.claims(token(), audiences=f"{'b' * 64}\n{AUD}"))
        get.assert_called_once()
        self.assertEqual(get.call_args.args[0], f'https://{TEAM}/cdn-cgi/access/certs')
        self.assertFalse(get.call_args.kwargs['allow_redirects'])

    def test_forged_expired_and_foreign_tokens_are_refused(self):
        now = int(time.time())
        bad = {
            'signed by someone else': token(signer='attacker'),
            'another application': token(aud=['c' * 64]),
            'another team': token(iss='https://evil.cloudflareaccess.com'),
            'expired': token(exp=now - 120),
            'not valid yet': token(nbf=now + 600),
            'no expiry': token(exp=None),
            'no audience': token(aud=None),
            'unsigned': jwt.encode({'aud': AUD, 'iss': f'https://{TEAM}'}, None, algorithm='none'),
            'public key used as an HMAC secret': jwt.encode({'aud': AUD}, 'x' * 64, 'HS256', headers={'kid': 'k1'}),
            'no key id': jwt.encode({'aud': AUD}, 'x' * 64, 'HS256'),
            'garbage': 'a.b.c',
            'oversized': 'a' * 9000,
            'absent': '',
        }
        with serves('k1'):
            for name, value in bad.items():
                with self.subTest(name):
                    self.assertIsNone(self.claims(value))

    def test_nothing_passes_before_the_team_and_audience_are_set(self):
        with serves('k1') as get:
            self.assertIsNone(self.claims(token(), team=''))
            self.assertIsNone(self.claims(token(), audiences=' \n'))
        get.assert_not_called()

    def test_a_rotated_key_is_picked_up_at_once(self):
        with serves('k1'):
            self.assertIsNotNone(self.claims(token()))
        with serves('k1', 'k2'):
            self.assertIsNotNone(self.claims(token('k2')))

    def test_unknown_key_ids_cannot_flood_cloudflare(self):
        with serves('k1') as get:
            for n in range(20):
                self.assertIsNone(self.claims(token(f'x{n % 2}', signer='k1')))
        self.assertLessEqual(get.call_count, 2)

    def test_keys_already_held_survive_a_cloudflare_outage(self):
        with serves('k1'):
            self.claims(token())
        cache.delete(f'sec_access_keys:{TEAM}:fresh')
        with serves(side_effect=requests.ConnectionError):
            self.assertIsNotNone(self.claims(token()))

    def test_without_keys_the_answer_is_unavailable_not_refused(self):
        outages = (
            {'side_effect': requests.ConnectionError},
            {'return_value': FakeResponse(status=500)},
            {'return_value': FakeResponse()},
            {'return_value': FakeResponse({'keys': []})},
            {'return_value': FakeResponse({'keys': [{'kid': 'k1', 'kty': 'nope'}]})},
        )
        for outage in outages:
            cache.clear()
            with self.subTest(outage), serves(**outage) as get:
                for _ in range(3):
                    self.assertRaises(Unavailable, self.claims, token())
                self.assertLessEqual(get.call_count, 2)

    def test_a_cache_outage_fails_closed(self):
        with serves('k1'), cache_down():
            self.assertRaises(Unavailable, self.claims, token())
