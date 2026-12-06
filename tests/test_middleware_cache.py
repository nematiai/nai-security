from datetime import timedelta
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.utils import timezone

from nai_security.models import (
    AllowedCountry,
    BlockedCountry,
    BlockedIP,
    BlockedUserAgent,
    RateLimitRule,
    WhitelistedIP,
    WhitelistedUser,
)
from nai_security.models.allowed_country import ALLOWED_COUNTRY_CACHE_KEY
from nai_security.models.blocked_user_agent import UA_PATTERN_CACHE_KEY
from nai_security.models.rate_limit_rule import RATE_LIMIT_RULE_CACHE_KEY

User = get_user_model()
from tests._middleware_base import SecurityMiddlewareBaseTest


class CacheInvalidationTest(TestCase):
    def setUp(self):
        cache.clear()

    def test_whitelisted_ip_save_clears_cache(self):
        cache.set('sec_whitelist:10.0.0.1', False, 300)
        WhitelistedIP.objects.create(ip_address='10.0.0.1')
        self.assertIsNone(cache.get('sec_whitelist:10.0.0.1'))

    def test_whitelisted_ip_delete_clears_cache(self):
        obj = WhitelistedIP.objects.create(ip_address='10.0.0.1')
        cache.set('sec_whitelist:10.0.0.1', True, 300)
        obj.delete()
        self.assertIsNone(cache.get('sec_whitelist:10.0.0.1'))

    def test_blocked_ip_save_clears_cache(self):
        cache.set('sec_blocked_ip:6.6.6.6', False, 300)
        BlockedIP.objects.create(ip_address='6.6.6.6')
        self.assertIsNone(cache.get('sec_blocked_ip:6.6.6.6'))

    def test_blocked_ip_delete_clears_cache(self):
        obj = BlockedIP.objects.create(ip_address='6.6.6.6')
        cache.set('sec_blocked_ip:6.6.6.6', True, 300)
        obj.delete()
        self.assertIsNone(cache.get('sec_blocked_ip:6.6.6.6'))

    def test_whitelisted_user_save_clears_cache(self):
        user = User.objects.create_user(username='cacheuser', password='pass')
        cache.set(f'sec_user_exempt:{user.pk}', '_none_', 300)
        WhitelistedUser.objects.create(user=user, exemption_type='all')
        self.assertIsNone(cache.get(f'sec_user_exempt:{user.pk}'))

    def test_whitelisted_user_delete_clears_cache(self):
        user = User.objects.create_user(username='cacheuser2', password='pass')
        obj = WhitelistedUser.objects.create(user=user, exemption_type='all')
        cache.set(f'sec_user_exempt:{user.pk}', 'all', 300)
        obj.delete()
        self.assertIsNone(cache.get(f'sec_user_exempt:{user.pk}'))

    def test_blocked_country_save_clears_cache(self):
        cache.set('sec_blocked_country:CN', False, 300)
        BlockedCountry.objects.create(code='CN')
        self.assertIsNone(cache.get('sec_blocked_country:CN'))

    def test_blocked_country_delete_clears_cache(self):
        obj = BlockedCountry.objects.create(code='CN')
        cache.set('sec_blocked_country:CN', True, 300)
        obj.delete()
        self.assertIsNone(cache.get('sec_blocked_country:CN'))

    def test_allowed_country_save_clears_cache(self):
        cache.set(ALLOWED_COUNTRY_CACHE_KEY, [], 300)
        AllowedCountry.objects.create(code='US')
        self.assertIsNone(cache.get(ALLOWED_COUNTRY_CACHE_KEY))

    def test_allowed_country_delete_clears_cache(self):
        obj = AllowedCountry.objects.create(code='US')
        cache.set(ALLOWED_COUNTRY_CACHE_KEY, ['US'], 300)
        obj.delete()
        self.assertIsNone(cache.get(ALLOWED_COUNTRY_CACHE_KEY))

    def test_a_queryset_delete_clears_the_cache_too(self):
        """Admin "delete selected" runs QuerySet.delete(), which skips Model.delete()."""
        user = User.objects.create_user(username='bulk')
        cases = [
            (WhitelistedIP.objects.create(ip_address='10.0.0.9'), ['sec_whitelist:10.0.0.9']),
            (WhitelistedUser.objects.create(user=user, exemption_type='all'), [f'sec_user_exempt:{user.pk}']),
            (BlockedCountry.objects.create(code='KP'), ['sec_blocked_country:KP', 'sec_blocked_country:__any__']),
            (AllowedCountry.objects.create(code='NZ'), [ALLOWED_COUNTRY_CACHE_KEY]),
            (BlockedUserAgent.objects.create(pattern='zgrab'), [UA_PATTERN_CACHE_KEY]),
            (RateLimitRule.objects.create(name='api', path_pattern='/api/'), [RATE_LIMIT_RULE_CACHE_KEY]),
        ]
        for row, keys in cases:
            with self.subTest(model=type(row).__name__):
                cache.set_many(dict.fromkeys(keys, 'stale'), 300)
                type(row).objects.filter(pk=row.pk).delete()
                self.assertEqual(cache.get_many(keys), {})


class BlockCacheTtlTest(SecurityMiddlewareBaseTest):
    def _ttls(self, spy):
        return {c.args[0]: c.args[2] for c in spy.set.call_args_list if len(c.args) == 3}

    def test_a_block_miss_expires_far_sooner_than_a_hit(self):
        """A miss cached for 300s left an IP blocked in the admin allowed for five
        more minutes on every worker that had already cached the miss."""
        with patch('nai_security.middleware.security.cache', wraps=cache) as spy:
            self.middleware(self._make_request(ip='8.8.8.8'))
        miss, hit = settings.NAI_SECURITY_BLOCK_MISS_CACHE_SECONDS, settings.NAI_SECURITY_RULE_CACHE_SECONDS
        self.assertEqual(self._ttls(spy)['sec_blocked_ip:8.8.8.8'], miss)
        self.assertLess(miss, hit)

    def test_a_real_block_keeps_the_long_ttl(self):
        BlockedIP.objects.create(ip_address='8.8.8.8')
        with patch('nai_security.middleware.security.cache', wraps=cache) as spy:
            response = self.middleware(self._make_request(ip='8.8.8.8'))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self._ttls(spy)['sec_blocked_ip:8.8.8.8'], settings.NAI_SECURITY_RULE_CACHE_SECONDS)

    def test_a_block_ttl_never_outlives_the_block(self):
        """A cache HIT returns the verdict without re-reading expires_at, so a block
        expiring in 30s kept returning 403 for the whole 300s entry."""
        BlockedIP.objects.create(
            ip_address='8.8.8.8',
            expires_at=timezone.now() + timedelta(seconds=30),
        )
        with patch('nai_security.middleware.security.cache', wraps=cache) as spy:
            response = self.middleware(self._make_request(ip='8.8.8.8'))
        self.assertEqual(response.status_code, 403)
        self.assertLessEqual(self._ttls(spy)['sec_blocked_ip:8.8.8.8'], 30)

    def test_an_expired_block_is_also_cached_as_a_short_miss(self):
        BlockedIP.objects.create(
            ip_address='8.8.8.8',
            expires_at=timezone.now() - timedelta(hours=1),
        )
        with patch('nai_security.middleware.security.cache', wraps=cache) as spy:
            self.middleware(self._make_request(ip='8.8.8.8'))
        self.assertEqual(self._ttls(spy)['sec_blocked_ip:8.8.8.8'], settings.NAI_SECURITY_BLOCK_MISS_CACHE_SECONDS)


class ExemptionCacheTtlTest(TestCase):
    """The same read-path gap on the other side: an exemption cached on a HIT stayed
    in force after its expires_at, so a temporary bypass outlived its deadline."""

    def test_an_exemption_ttl_never_outlives_the_row(self):
        from nai_security.middleware.lookups import get_user_exemption

        user = User.objects.create_user(username='expiring')
        WhitelistedUser.objects.create(
            user=user,
            exemption_type='all',
            expires_at=timezone.now() + timedelta(seconds=30),
        )
        cache.clear()
        with patch('nai_security.middleware.lookups.cache', wraps=cache) as spy:
            self.assertEqual(get_user_exemption(user.pk), 'all')
        ttls = {c.args[0]: c.args[2] for c in spy.set.call_args_list if len(c.args) == 3}
        self.assertLessEqual(ttls[f'sec_user_exempt:{user.pk}'], 30)

    @override_settings(NAI_SECURITY_WHITELIST_CACHE_SECONDS=42)
    def test_the_whitelist_cache_time_is_a_setting(self):
        from nai_security.middleware.lookups import get_user_exemption, is_ip_whitelisted

        user = User.objects.create_user(username='listed')
        WhitelistedUser.objects.create(user=user, exemption_type='all')
        cache.clear()
        with patch('nai_security.middleware.lookups.cache', wraps=cache) as spy:
            get_user_exemption(user.pk)
            get_user_exemption(user.pk + 1)
            is_ip_whitelisted('10.0.0.1')
        self.assertEqual([c.args[2] for c in spy.set.call_args_list], [42, 42, 42])


class CacheTimeSettingsTest(SecurityMiddlewareBaseTest):
    def test_each_cache_time_is_a_setting(self):
        from nai_security.middleware.countries import any_country_blocked, is_country_blocked

        BlockedIP.objects.create(ip_address='8.8.8.8')
        BlockedIP.objects.create(ip_address='7.7.7.7', expires_at=timezone.now() - timedelta(hours=1))
        rules = ['sec_blocked_ip:8.8.8.8', 'sec_blocked_country:NZ', 'sec_blocked_country:__any__',
                 ALLOWED_COUNTRY_CACHE_KEY, RATE_LIMIT_RULE_CACHE_KEY, UA_PATTERN_CACHE_KEY]  # fmt: skip
        misses = ['sec_blocked_ip:9.9.9.9', 'sec_blocked_ip:7.7.7.7']
        cases = {'RULE': rules, 'BLOCK_MISS': misses, 'SETTINGS': ['security_settings']}
        for name, keys in cases.items():
            with self.subTest(name), override_settings(**{f'NAI_SECURITY_{name}_CACHE_SECONDS': 0}):
                cache.clear()
                for ip in ('8.8.8.8', '9.9.9.9', '7.7.7.7'):
                    self.middleware(self._make_request(ip=ip))
                is_country_blocked('NZ'), any_country_blocked(), AllowedCountry.active_codes()
                RateLimitRule.active_rules(), BlockedUserAgent.is_user_agent_blocked('curl')
                self.assertEqual(cache.get_many(keys), {})
