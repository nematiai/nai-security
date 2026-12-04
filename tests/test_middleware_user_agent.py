from django.contrib.auth import get_user_model
from django.core.cache import cache

from nai_security.models import (
    BlockedUserAgent,
    SecurityLog,
    SecuritySettings,
)

User = get_user_model()
from tests._middleware_base import SecurityMiddlewareBaseTest

# ------------------------------------------------------------------
# User-agent blocking
# ------------------------------------------------------------------


class UserAgentBlockTest(SecurityMiddlewareBaseTest):
    def test_blocked_user_agent_contains(self):
        BlockedUserAgent.objects.create(pattern='BadBot', block_type='contains')
        request = self._make_request(user_agent='BadBot/1.0')
        self.assertEqual(self.middleware(request).status_code, 403)

    def test_blocked_user_agent_exact(self):
        BlockedUserAgent.objects.create(pattern='evilbot/2.0', block_type='exact')
        request = self._make_request(user_agent='EvilBot/2.0')
        self.assertEqual(self.middleware(request).status_code, 403)

    def test_blocked_user_agent_regex(self):
        BlockedUserAgent.objects.create(pattern=r'curl/\d+', block_type='regex')
        request = self._make_request(user_agent='curl/7.68')
        self.assertEqual(self.middleware(request).status_code, 403)

    def test_normal_user_agent_passes(self):
        BlockedUserAgent.objects.create(pattern='BadBot', block_type='contains')
        request = self._make_request(user_agent='Mozilla/5.0')
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_empty_user_agent_passes(self):
        BlockedUserAgent.objects.create(pattern='BadBot', block_type='contains')
        request = self._make_request(user_agent='')
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_user_agent_blocking_disabled(self):
        settings = SecuritySettings.get_settings()
        settings.user_agent_blocking_enabled = False
        settings.save()
        cache.clear()
        BlockedUserAgent.objects.create(pattern='BadBot', block_type='contains')
        request = self._make_request(user_agent='BadBot/1.0')
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_user_agent_block_logs_event(self):
        BlockedUserAgent.objects.create(pattern='BadBot', block_type='contains')
        request = self._make_request(user_agent='BadBot/1.0')
        self.middleware(request)
        self.assertTrue(SecurityLog.objects.filter(action='USER_AGENT_BLOCK').exists())


# ------------------------------------------------------------------
# UA block count batching
# ------------------------------------------------------------------


class UABlockCountBatchingTest(SecurityMiddlewareBaseTest):
    def test_count_accumulates_in_cache(self):
        pattern = BlockedUserAgent.objects.create(pattern='BadBot', block_type='contains')
        for _ in range(5):
            request = self._make_request(user_agent='BadBot/1.0')
            self.middleware(request)
        pattern.refresh_from_db()
        self.assertEqual(pattern.block_count, 0)
        self.assertEqual(cache.get(f"sec_ua_count:{pattern.pk}"), 5)

    def test_count_flushes_at_threshold(self):
        pattern = BlockedUserAgent.objects.create(pattern='BadBot', block_type='contains')
        cache.set(f"sec_ua_count:{pattern.pk}", 99, 3600)
        request = self._make_request(user_agent='BadBot/1.0')
        self.middleware(request)
        pattern.refresh_from_db()
        self.assertEqual(pattern.block_count, 100)
        self.assertIsNone(cache.get(f"sec_ua_count:{pattern.pk}"))


# ------------------------------------------------------------------
# Dangerous path catalog (sullo/nikto)
# ------------------------------------------------------------------


class PathBlockTest(SecurityMiddlewareBaseTest):
    def test_git_path_blocked(self):
        request = self._make_request(path='/.git/config')
        self.assertEqual(self.middleware(request).status_code, 403)

    def test_env_path_blocked(self):
        request = self._make_request(path='/.env')
        self.assertEqual(self.middleware(request).status_code, 403)

    def test_normal_path_passes(self):
        request = self._make_request(path='/accounts/login/')
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_path_blocking_disabled(self):
        settings = SecuritySettings.get_settings()
        settings.path_blocking_enabled = False
        settings.save()
        cache.clear()
        request = self._make_request(path='/.git/config')
        self.assertEqual(self.middleware(request).status_code, 200)

    def test_path_block_logs_event(self):
        request = self._make_request(path='/.env')
        self.middleware(request)
        self.assertTrue(SecurityLog.objects.filter(action='PATH_BLOCK', path='/.env').exists())

    def test_double_slash_does_not_bypass(self):
        # RequestFactory urlparses its path arg and reads '//.git' as a netloc,
        # so the leading slashes only survive via an explicit PATH_INFO.
        request = self._make_request(path='/', PATH_INFO='//.git/config')
        self.assertEqual(self.middleware(request).status_code, 403)

    def test_dot_segment_does_not_bypass(self):
        request = self._make_request(path='/./.git/config')
        self.assertEqual(self.middleware(request).status_code, 403)

    def test_ssh_key_path_blocked(self):
        request = self._make_request(path='/.ssh/id_rsa')
        self.assertEqual(self.middleware(request).status_code, 403)

    def test_well_known_passes(self):
        request = self._make_request(path='/.well-known/acme-challenge/token')
        self.assertEqual(self.middleware(request).status_code, 200)
