import time
from unittest import mock

from django.contrib.auth.signals import user_login_failed
from django.core.cache import cache
from django.test import RequestFactory, TestCase

from nai_security.models import BlockedIP
from tests._auto_blocker_base import _blocked
from tests._v240 import set_security as _set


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
