"""SecurityMiddleware with private pages and Cloudflare-only mode on."""

import builtins
from unittest import mock

import requests
from django.conf import settings
from django.test import TestCase, override_settings

from nai_security.access import HEADER
from nai_security.checks import check_access_dependency
from nai_security.models import BlockedIP, SecurityLog, WhitelistedIP
from nai_security.origin import HEADER as ORIGIN_HEADER
from nai_security.origin import origin_secret
from nai_security.services.auto_blocker import AutoBlocker
from tests._access import AUD, TEAM, VISITOR, serves, token
from tests._v240 import set_security

LOGIN = '/admin/login/'


class _Guard(TestCase):
    def get(self, path=LOGIN, ip=VISITOR, **headers):
        return self.client.get(path, REMOTE_ADDR=ip, headers=headers).status_code

    def actions(self):
        return list(SecurityLog.objects.order_by('id').values_list('action', flat=True))


class PrivatePagesTest(_Guard):
    def setUp(self):
        set_security(private_paths='/admin/', access_team_domain=TEAM, access_audiences=AUD)

    def test_only_a_signed_in_teammate_gets_in(self):
        with serves('k1'):
            self.assertEqual(self.get(**{HEADER: token()}), 200)
            self.assertEqual(self.actions(), [])
            self.assertEqual(self.get(), 403)
            self.assertEqual(self.get(**{HEADER: token(signer='attacker')}), 403)
        self.assertEqual(self.actions(), ['PRIVATE_PATH', 'PRIVATE_PATH'])

    def test_other_pages_are_untouched(self):
        with serves('k1') as get:
            self.assertNotEqual(self.get('/'), 403)
        get.assert_not_called()

    def test_an_allowlisted_ip_still_needs_the_token(self):
        WhitelistedIP.objects.create(ip_address=VISITOR)
        self.assertEqual(self.get(), 403)

    def test_a_blocked_ip_stays_blocked_with_a_token(self):
        BlockedIP.objects.create(ip_address=VISITOR)
        with serves('k1'):
            self.assertEqual(self.get(**{HEADER: token()}), 403)
        self.assertEqual(self.actions(), ['IP_BLOCK'])

    def test_repeated_tries_block_the_ip(self):
        set_security(auto_block_ip_threshold=3)
        for _ in range(3):
            self.get()
        self.assertTrue(AutoBlocker.check_and_block_ip(VISITOR))

    def test_another_sites_page_cannot_get_its_visitors_blocked(self):
        set_security(auto_block_ip_threshold=3)
        for _ in range(5):
            self.assertEqual(self.get(**{'Sec-Fetch-Site': 'cross-site'}), 403)
        self.assertEqual(set(self.actions()), {'PRIVATE_PATH_CROSS_SITE'})
        self.assertFalse(AutoBlocker.check_and_block_ip(VISITOR))

    def test_an_outage_closes_the_page_without_blaming_the_visitor(self):
        with serves(side_effect=requests.ConnectionError):
            self.assertEqual(self.get(**{HEADER: token()}), 503)
        self.assertEqual(self.actions(), [])

    def test_a_missing_library_closes_the_page_and_the_deploy_check_says_so(self):
        real = builtins.__import__

        def without_jwt(name, *args, **kwargs):
            if name == 'jwt':
                raise ImportError(name)
            return real(name, *args, **kwargs)

        value = token()
        self.assertEqual(check_access_dependency(None), [])
        with mock.patch('builtins.__import__', without_jwt):
            self.assertEqual(self.get(**{HEADER: value}), 503)
            self.assertEqual([w.id for w in check_access_dependency(None)], ['nai_security.W028'])

    def test_off_by_default(self):
        set_security(private_paths='')
        self.assertEqual(self.get(), 200)
        self.assertEqual(check_access_dependency(None), [])


class CloudflareOnlyTest(_Guard):
    def setUp(self):
        set_security(cloudflare_only=True)

    def test_a_request_without_our_header_is_refused(self):
        self.assertEqual(self.get(), 403)
        self.assertEqual(self.get(**{ORIGIN_HEADER: 'guess'}), 403)
        self.assertEqual(self.get(**{ORIGIN_HEADER: origin_secret()}), 200)
        self.assertEqual(self.actions(), ['ORIGIN_BYPASS', 'ORIGIN_BYPASS'])

    def test_a_broken_transform_rule_never_gets_visitors_blocked(self):
        set_security(auto_block_ip_threshold=2)
        for _ in range(4):
            self.get()
        self.assertFalse(AutoBlocker.check_and_block_ip(VISITOR))

    def test_health_checks_and_local_requests_still_pass(self):
        self.assertNotEqual(self.get('/health/'), 403)
        self.assertEqual(self.get(ip='127.0.0.1'), 200)

    def test_a_secret_key_rotation_keeps_the_old_header_working(self):
        old = origin_secret()
        with override_settings(SECRET_KEY='n' * 60, SECRET_KEY_FALLBACKS=[settings.SECRET_KEY]):
            self.assertNotEqual(origin_secret(), old)
            self.assertEqual(self.get(**{ORIGIN_HEADER: old}), 200)
        with override_settings(SECRET_KEY='n' * 60, SECRET_KEY_FALLBACKS=[]):
            self.assertEqual(self.get(**{ORIGIN_HEADER: old}), 403)
