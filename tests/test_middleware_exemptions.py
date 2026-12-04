from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.utils import timezone

from nai_security.models import (
    BlockedCountry,
    BlockedIP,
    BlockedUserAgent,
    WhitelistedUser,
)

User = get_user_model()
from tests._middleware_base import SecurityMiddlewareBaseTest

# ------------------------------------------------------------------
# User whitelist exemptions (core bug fix)
# ------------------------------------------------------------------


class UserWhitelistTest(SecurityMiddlewareBaseTest):
    def setUp(self):
        super().setUp()
        self.user = User.objects.create_user(username='testuser', password='testpass')

    def test_all_exemption_bypasses_ip_block(self):
        WhitelistedUser.objects.create(user=self.user, exemption_type='all')
        BlockedIP.objects.create(ip_address='8.8.8.8')
        request = self._make_request(ip='8.8.8.8', user=self.user)
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_ip_block_exemption_bypasses_ip_block(self):
        WhitelistedUser.objects.create(user=self.user, exemption_type='ip_block')
        BlockedIP.objects.create(ip_address='8.8.8.8')
        request = self._make_request(ip='8.8.8.8', user=self.user)
        self.assertEqual(self.middleware(request).status_code, 200)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value='RU')
    def test_geo_block_exemption_bypasses_country_block(self, mock_geo):
        WhitelistedUser.objects.create(user=self.user, exemption_type='geo_block')
        BlockedCountry.objects.create(code='RU', name='Russia')
        request = self._make_request(user=self.user)
        self.assertEqual(self.middleware(request).status_code, 200)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value='RU')
    def test_ip_block_exemption_does_not_bypass_country_block(self, mock_geo):
        WhitelistedUser.objects.create(user=self.user, exemption_type='ip_block')
        BlockedCountry.objects.create(code='RU', name='Russia')
        request = self._make_request(user=self.user)
        self.assertEqual(self.middleware(request).status_code, 403)

    @patch('nai_security.middleware.security.get_country_from_ip', return_value='RU')
    def test_all_exemption_bypasses_country_block(self, mock_geo):
        WhitelistedUser.objects.create(user=self.user, exemption_type='all')
        BlockedCountry.objects.create(code='RU', name='Russia')
        request = self._make_request(user=self.user)
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_all_exemption_bypasses_user_agent_block(self):
        WhitelistedUser.objects.create(user=self.user, exemption_type='all')
        BlockedUserAgent.objects.create(pattern='BadBot', block_type='contains')
        request = self._make_request(user_agent='BadBot/1.0', user=self.user)
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_expired_whitelist_does_not_bypass(self):
        WhitelistedUser.objects.create(
            user=self.user,
            exemption_type='all',
            expires_at=timezone.now() - timedelta(hours=1),
        )
        BlockedIP.objects.create(ip_address='8.8.8.8')
        request = self._make_request(ip='8.8.8.8', user=self.user)
        self.assertEqual(self.middleware(request).status_code, 403)

    def test_inactive_whitelist_does_not_bypass(self):
        WhitelistedUser.objects.create(
            user=self.user,
            exemption_type='all',
            is_active=False,
        )
        BlockedIP.objects.create(ip_address='8.8.8.8')
        request = self._make_request(ip='8.8.8.8', user=self.user)
        self.assertEqual(self.middleware(request).status_code, 403)

    def test_anonymous_user_gets_no_exemption(self):
        BlockedIP.objects.create(ip_address='8.8.8.8')
        request = self._make_request(ip='8.8.8.8')
        self.assertEqual(self.middleware(request).status_code, 403)
