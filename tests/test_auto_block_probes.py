from datetime import timedelta

from django.test import TestCase
from django.utils import timezone

from nai_security.models import BlockedIP, WhitelistedIP, WhitelistedUser
from nai_security.services.auto_blocker import AutoBlocker
from tests._auto_blocker_base import _blocked
from tests._middleware_base import SecurityMiddlewareBaseTest, User
from tests._v240 import set_security as _set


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
