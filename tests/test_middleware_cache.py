from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase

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
