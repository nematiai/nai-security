from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import DatabaseError
from django.test import override_settings
from django.utils import timezone

from nai_security.models import (
    BlockedIP,
    SecurityLog,
    SecuritySettings,
    WhitelistedIP,
)

User = get_user_model()
from tests._middleware_base import SecurityMiddlewareBaseTest


class DatabaseUnavailableTest(SecurityMiddlewareBaseTest):
    def test_returns_503_not_500_when_settings_unreadable(self):
        with patch(
            'nai_security.middleware.security.SecuritySettings.get_settings',
            side_effect=DatabaseError('connection refused'),
        ):
            self.assertEqual(self.middleware(self._make_request()).status_code, 503)

    def test_exempt_path_still_answers_when_database_is_down(self):
        with patch(
            'nai_security.middleware.security.SecuritySettings.get_settings',
            side_effect=DatabaseError('connection refused'),
        ):
            response = self.middleware(self._make_request(path='/health/'))
        self.assertEqual(response.status_code, 200)


class LocalhostBypassTest(SecurityMiddlewareBaseTest):
    def test_localhost_ipv4(self):
        request = self._make_request(ip='127.0.0.1')
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_localhost_ipv6(self):
        request = self._make_request(ip='::1')
        self.assertEqual(self.middleware(request).status_code, 200)


class ProxiedLoopbackTest(SecurityMiddlewareBaseTest):
    """nginx to gunicorn on 127.0.0.1 resolved every client to loopback, and the
    loopback bypass then returned before any check ran."""

    def test_forwarded_request_from_loopback_is_still_checked(self):
        request = self._make_request(
            path='/.env',
            ip='127.0.0.1',
            HTTP_X_FORWARDED_FOR='203.0.113.9',
        )
        self.assertEqual(self.middleware(request).status_code, 403)

    def test_unforwarded_loopback_still_bypasses(self):
        request = self._make_request(path='/.env', ip='127.0.0.1')
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_unix_socket_request_is_still_checked(self):
        """gunicorn on a unix socket sets REMOTE_ADDR to '' — a proxy, not a peer."""
        request = self._make_request(path='/.env', ip='')
        self.assertEqual(self.middleware(request).status_code, 403)

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=1)
    def test_blocked_ip_behind_a_loopback_proxy_is_blocked(self):
        BlockedIP.objects.create(ip_address='203.0.113.9')
        request = self._make_request(ip='127.0.0.1', HTTP_X_FORWARDED_FOR='203.0.113.9')
        self.assertEqual(self.middleware(request).status_code, 403)


# ------------------------------------------------------------------
# IP whitelist
# ------------------------------------------------------------------


class IPWhitelistTest(SecurityMiddlewareBaseTest):
    def test_whitelisted_ip_bypass(self):
        WhitelistedIP.objects.create(ip_address='10.0.0.1')
        request = self._make_request(ip='10.0.0.1')
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_inactive_whitelist_does_not_bypass(self):
        WhitelistedIP.objects.create(ip_address='10.0.0.2', is_active=False)
        BlockedIP.objects.create(ip_address='10.0.0.2')
        request = self._make_request(ip='10.0.0.2')
        self.assertEqual(self.middleware(request).status_code, 403)


# ------------------------------------------------------------------
# IP blocking
# ------------------------------------------------------------------


class IPBlockTest(SecurityMiddlewareBaseTest):
    def test_blocked_ip(self):
        BlockedIP.objects.create(ip_address='6.6.6.6')
        request = self._make_request(ip='6.6.6.6')
        self.assertEqual(self.middleware(request).status_code, 403)

    def test_expired_block_passes(self):
        BlockedIP.objects.create(
            ip_address='7.7.7.7',
            expires_at=timezone.now() - timedelta(hours=1),
        )
        request = self._make_request(ip='7.7.7.7')
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_ip_blocking_disabled(self):
        settings = SecuritySettings.get_settings()
        settings.ip_blocking_enabled = False
        settings.save()
        cache.clear()
        BlockedIP.objects.create(ip_address='6.6.6.6')
        request = self._make_request(ip='6.6.6.6')
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_blocked_ip_logs_event(self):
        BlockedIP.objects.create(ip_address='6.6.6.6')
        request = self._make_request(ip='6.6.6.6')
        self.middleware(request)
        self.assertTrue(SecurityLog.objects.filter(action='IP_BLOCK').exists())
