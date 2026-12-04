from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase

from nai_security.models import (
    AllowedCountry,
    BlockedCountry,
    BlockedDomain,
    BlockedEmail,
    BlockedIP,
    BlockedUserAgent,
    SecuritySettings,
    WhitelistedIP,
    WhitelistedUser,
)


def _disable(flag):
    row = SecuritySettings.get_settings()
    setattr(row, flag, False)
    row.save()


User = get_user_model()


class BlockedIPTest(TestCase):
    def test_create_and_expire(self):
        from datetime import timedelta

        from django.utils import timezone

        ip = BlockedIP.objects.create(ip_address='1.2.3.4', reason='test')
        self.assertTrue(ip.is_active)
        self.assertFalse(ip.is_expired())

        ip.expires_at = timezone.now() - timedelta(hours=1)
        ip.save()
        self.assertTrue(ip.is_expired())

    def test_str(self):
        ip = BlockedIP.objects.create(ip_address='5.6.7.8', is_auto_blocked=True)
        self.assertIn('AUTO', str(ip))


class BlockedEmailTest(TestCase):
    def test_is_blocked(self):
        BlockedEmail.objects.create(email='bad@test.com')
        self.assertTrue(BlockedEmail.is_email_blocked('bad@test.com'))
        self.assertTrue(BlockedEmail.is_email_blocked('BAD@TEST.COM'))
        self.assertFalse(BlockedEmail.is_email_blocked('good@test.com'))

    def test_disabled_flag_stops_blocking(self):
        self.addCleanup(cache.clear)
        BlockedEmail.objects.create(email='bad@test.com')
        _disable('email_blocking_enabled')
        self.assertFalse(BlockedEmail.is_email_blocked('bad@test.com'))

    def test_normalizes_to_lowercase(self):
        e = BlockedEmail.objects.create(email='UPPER@TEST.COM')
        e.refresh_from_db()
        self.assertEqual(e.email, 'upper@test.com')


class BlockedDomainTest(TestCase):
    def test_is_domain_blocked(self):
        BlockedDomain.objects.create(domain='tempmail.com')
        self.assertTrue(BlockedDomain.is_domain_blocked('user@tempmail.com'))
        self.assertFalse(BlockedDomain.is_domain_blocked('user@gmail.com'))

    def test_disabled_flag_stops_blocking(self):
        self.addCleanup(cache.clear)
        BlockedDomain.objects.create(domain='tempmail.com')
        _disable('domain_blocking_enabled')
        self.assertFalse(BlockedDomain.is_domain_blocked('user@tempmail.com'))

    def test_normalizes_domain(self):
        d = BlockedDomain.objects.create(domain='  TEMPMAIL.COM  ')
        d.refresh_from_db()
        self.assertEqual(d.domain, 'tempmail.com')


class BlockedUserAgentTest(TestCase):
    def test_contains_match(self):
        BlockedUserAgent.objects.create(pattern='AhrefsBot', block_type='contains')
        blocked, pattern = BlockedUserAgent.is_user_agent_blocked('Mozilla/5.0 AhrefsBot/7.0')
        self.assertTrue(blocked)
        self.assertIsNotNone(pattern)

    def test_exact_match(self):
        BlockedUserAgent.objects.create(pattern='badbot', block_type='exact')
        blocked, _ = BlockedUserAgent.is_user_agent_blocked('badbot')
        self.assertTrue(blocked)
        blocked, _ = BlockedUserAgent.is_user_agent_blocked('badbot/1.0')
        self.assertFalse(blocked)

    def test_regex_match(self):
        BlockedUserAgent.objects.create(pattern=r'zgrab/\d+', block_type='regex')
        blocked, _ = BlockedUserAgent.is_user_agent_blocked('zgrab/2')
        self.assertTrue(blocked)

    def test_empty_ua(self):
        blocked, _ = BlockedUserAgent.is_user_agent_blocked('')
        self.assertFalse(blocked)

    def test_pattern_cache_invalidates_on_save(self):
        ua = BlockedUserAgent.objects.create(pattern='AhrefsBot', block_type='contains')
        self.assertTrue(BlockedUserAgent.is_user_agent_blocked('AhrefsBot/7.0')[0])
        ua.is_active = False
        ua.save()
        self.assertFalse(BlockedUserAgent.is_user_agent_blocked('AhrefsBot/7.0')[0])

    def test_catastrophic_regex_rejected(self):
        from django.core.exceptions import ValidationError

        ua = BlockedUserAgent(pattern='(a+)+$', block_type='regex')
        with self.assertRaises(ValidationError) as ctx:
            ua.full_clean()
        self.assertIn('pattern', ctx.exception.error_dict)

    def test_safe_regex_accepted(self):
        for pattern in (r'zgrab/\d+', r'(?:bot|spider)', r'(curl|wget)'):
            BlockedUserAgent(pattern=pattern, block_type='regex').full_clean()

    def test_regex_input_is_capped(self):
        BlockedUserAgent.objects.create(pattern='a{513}', block_type='regex')
        self.assertFalse(BlockedUserAgent.is_user_agent_blocked('a' * 600)[0])
        BlockedUserAgent.objects.create(pattern='b{512}', block_type='regex')
        self.assertTrue(BlockedUserAgent.is_user_agent_blocked('b' * 600)[0])

    def test_contains_is_not_capped(self):
        BlockedUserAgent.objects.create(pattern='AhrefsBot', block_type='contains')
        self.assertTrue(BlockedUserAgent.is_user_agent_blocked('x' * 600 + 'AhrefsBot')[0])


class BlockedCountryTest(TestCase):
    def test_auto_name(self):
        c = BlockedCountry.objects.create(code='US')
        self.assertEqual(c.name, 'United States')


class AllowedCountryTest(TestCase):
    def test_whitelist_mode(self):
        self.assertFalse(AllowedCountry.is_whitelist_mode())
        self.assertFalse(AllowedCountry.is_country_allowed('US'))

        AllowedCountry.objects.create(code='US', name='United States')
        self.assertTrue(AllowedCountry.is_whitelist_mode())
        self.assertTrue(AllowedCountry.is_country_allowed('US'))
        self.assertFalse(AllowedCountry.is_country_allowed('CN'))


class WhitelistedIPTest(TestCase):
    def test_is_whitelisted(self):
        WhitelistedIP.objects.create(ip_address='10.0.0.1')
        self.assertTrue(WhitelistedIP.is_whitelisted('10.0.0.1'))
        self.assertFalse(WhitelistedIP.is_whitelisted('10.0.0.2'))


class WhitelistedUserTest(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='testuser', password='pass')

    def test_is_whitelisted(self):
        WhitelistedUser.objects.create(user=self.user, exemption_type='all')
        self.assertTrue(WhitelistedUser.is_whitelisted(self.user))
        self.assertTrue(WhitelistedUser.is_whitelisted(self.user, 'rate_limit'))

    def test_expired(self):
        from datetime import timedelta

        from django.utils import timezone

        WhitelistedUser.objects.create(
            user=self.user,
            exemption_type='all',
            expires_at=timezone.now() - timedelta(hours=1),
        )
        self.assertFalse(WhitelistedUser.is_whitelisted(self.user))

    def test_anonymous_user(self):
        from django.contrib.auth.models import AnonymousUser

        self.assertFalse(WhitelistedUser.is_whitelisted(AnonymousUser()))
