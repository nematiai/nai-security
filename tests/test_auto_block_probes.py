import time
from datetime import timedelta
from unittest import mock

from django.contrib.auth.signals import user_login_failed
from django.core.cache import cache
from django.test import RequestFactory, TestCase
from django.utils import timezone

from nai_security.models import BlockedIP, SecuritySettings, WhitelistedIP, WhitelistedUser
from nai_security.services.auto_blocker import AutoBlocker
from tests._middleware_base import SecurityMiddlewareBaseTest, User


def _set(**fields):
    SecuritySettings.objects.update_or_create(pk=1, defaults=fields)
    cache.clear()


def _blocked(ip):
    return BlockedIP.objects.filter(ip_address=ip, is_active=True, is_auto_blocked=True).exists()


class BlockIPTest(TestCase):
    def setUp(self):
        _set(auto_block_ip_duration_hours=24)

    def test_blocks_with_the_configured_expiry(self):
        self.assertTrue(AutoBlocker.block_ip('6.6.6.6', 'probe'))
        expires = BlockedIP.objects.get(ip_address='6.6.6.6').expires_at
        self.assertTrue(timedelta(hours=23) < expires - timezone.now() < timedelta(hours=25))

    def test_never_blocks_loopback_or_unspecified(self):
        for ip in ('127.0.0.1', '::1', '0.0.0.0'):
            self.assertFalse(AutoBlocker.block_ip(ip, 'probe'))
        self.assertFalse(BlockedIP.objects.exists())

    def test_never_blocks_a_whitelisted_ip(self):
        WhitelistedIP.objects.create(ip_address='6.6.6.6', is_active=True)
        self.assertFalse(AutoBlocker.block_ip('6.6.6.6', 'probe'))

    def test_renews_a_block_that_expired_but_was_not_cleaned_up(self):
        BlockedIP.objects.create(ip_address='6.6.6.6', is_active=True, expires_at=timezone.now() - timedelta(minutes=1))
        self.assertTrue(AutoBlocker.block_ip('6.6.6.6', 'probe'))
        self.assertGreater(BlockedIP.objects.get(ip_address='6.6.6.6').expires_at, timezone.now())


class PathProbeTest(SecurityMiddlewareBaseTest):
    def test_a_probe_blocks_the_ip_for_every_later_request(self):
        _set(auto_block_path_probe=True)
        self.assertEqual(self.middleware(self._make_request('/.env', ip='9.9.9.9')).status_code, 403)
        self.assertTrue(_blocked('9.9.9.9'))
        self.assertEqual(self.middleware(self._make_request('/', ip='9.9.9.9')).status_code, 403)

    def test_a_probe_another_page_made_the_browser_send_does_not_block(self):
        _set(auto_block_path_probe=True)
        for site in ('cross-site', 'same-site', 'same-origin'):
            request = self._make_request('/.env', ip='9.9.9.9', HTTP_SEC_FETCH_SITE=site)
            self.assertEqual(self.middleware(request).status_code, 403)
        self.assertFalse(BlockedIP.objects.exists())

    def test_a_url_the_user_typed_still_blocks(self):
        _set(auto_block_path_probe=True)
        self.middleware(self._make_request('/.env', ip='9.9.9.9', HTTP_SEC_FETCH_SITE='none'))
        self.assertTrue(_blocked('9.9.9.9'))

    def test_off_by_default(self):
        self.middleware(self._make_request('/.env', ip='9.9.9.9'))
        self.assertFalse(BlockedIP.objects.exists())
        self.assertEqual(self.middleware(self._make_request('/', ip='9.9.9.9')).status_code, 200)

    def test_a_user_with_any_exemption_is_not_blocked(self):
        _set(auto_block_path_probe=True)
        user = User.objects.create_user(username='ops', password='x')
        WhitelistedUser.objects.create(user=user, exemption_type='rate_limit', is_active=True)
        self.middleware(self._make_request('/.git/config', ip='9.9.9.9', user=user))
        self.assertFalse(BlockedIP.objects.exists())


class UsernameSprayTest(TestCase):
    def setUp(self):
        _set(auto_block_spray_usernames=10, auto_block_spray_window_minutes=10)
        self.factory = RequestFactory()

    def _fail(self, username, ip='7.7.7.7', **extra):
        request = self.factory.post('/login/', **extra)
        request.META['REMOTE_ADDR'] = ip
        credentials = {'username': username, 'password': '********************'}
        user_login_failed.send(sender=__name__, credentials=credentials, request=request)

    def test_ten_usernames_from_one_ip_block_it(self):
        for i in range(10):
            self._fail(f'user{i}')
        self.assertTrue(_blocked('7.7.7.7'))

    def test_cross_site_login_posts_are_not_counted(self):
        for i in range(10):
            self._fail(f'user{i}', HTTP_SEC_FETCH_SITE='cross-site')
        self.assertFalse(_blocked('7.7.7.7'))

    def test_same_origin_login_posts_are_counted(self):
        for i in range(10):
            self._fail(f'user{i}', HTTP_SEC_FETCH_SITE='same-origin')
        self.assertTrue(_blocked('7.7.7.7'))

    def test_nine_usernames_do_not(self):
        for i in range(9):
            self._fail(f'user{i}')
        self.assertFalse(_blocked('7.7.7.7'))

    def test_one_username_retried_does_not(self):
        for _ in range(20):
            self._fail('alice')
        self.assertFalse(_blocked('7.7.7.7'))

    def test_case_and_whitespace_variants_count_once(self):
        for i in range(9):
            self._fail(f'user{i}')
        self._fail(' USER0 ')
        self.assertFalse(_blocked('7.7.7.7'))

    def test_each_ip_is_counted_on_its_own(self):
        for i in range(5):
            self._fail(f'user{i}', ip='7.7.7.7')
            self._fail(f'user{i + 5}', ip='8.8.4.4')
        self.assertFalse(BlockedIP.objects.exists())

    def test_failures_older_than_the_window_do_not_count(self):
        start = time.time()
        with mock.patch('time.time', return_value=start):
            for i in range(9):
                self._fail(f'user{i}')
        with mock.patch('time.time', return_value=start + 601):
            self._fail('user9')
        self.assertFalse(_blocked('7.7.7.7'))

    def test_off_when_the_threshold_is_zero(self):
        _set(auto_block_spray_usernames=0)
        for i in range(20):
            self._fail(f'user{i}')
        self.assertFalse(BlockedIP.objects.exists())

    def test_usernames_are_not_kept_in_clear(self):
        self._fail('secret-admin')
        keys = [k for k in cache._cache if 'sec_spray' in k]
        self.assertTrue(keys)
        self.assertNotIn('secret-admin', repr(keys))

    def test_a_failure_without_a_request_is_ignored(self):
        user_login_failed.send(sender=__name__, credentials={'username': 'x'}, request=None)
        self.assertFalse(BlockedIP.objects.exists())
