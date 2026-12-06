from django.test import TestCase

from nai_security.models import BlockedUserAgent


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
