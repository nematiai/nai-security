from django.core.cache import cache
from django.test import TestCase


class WhitelistAutoResetTest(TestCase):
    """Saving an active WhitelistedUser must reset axes lockout (any exemption)."""

    def setUp(self):
        from axes.models import AccessAttempt
        from django.contrib.auth import get_user_model

        from nai_security.models import WhitelistedUser

        cache.clear()
        AccessAttempt.objects.all().delete()
        WhitelistedUser.objects.all().delete()

        User = get_user_model()
        self.user = User.objects.create_user(username='bob', password='pw')

    def test_save_with_exemption_all_clears_access_attempts(self):
        from axes.models import AccessAttempt

        from nai_security.models import WhitelistedUser

        AccessAttempt.objects.create(
            username='bob',
            ip_address='9.9.9.9',
            user_agent='ua',
            failures_since_start=10,
        )
        self.assertEqual(AccessAttempt.objects.filter(username='bob').count(), 1)

        WhitelistedUser.objects.create(user=self.user, exemption_type='all', is_active=True)

        self.assertEqual(
            AccessAttempt.objects.filter(username='bob').count(),
            0,
            "Whitelisting with exemption_type='all' must clear AccessAttempt rows",
        )

    def test_save_resets_only_for_lockout_covering_exemption(self):
        """A rate_limit row must never clear a lockout; a 'lockout' row must."""
        from axes.models import AccessAttempt

        from nai_security.models import WhitelistedUser

        AccessAttempt.objects.create(username='bob', ip_address='9.9.9.9', user_agent='ua', failures_since_start=10)
        row = WhitelistedUser.objects.create(user=self.user, exemption_type='rate_limit', is_active=True)
        self.assertEqual(AccessAttempt.objects.filter(username='bob').count(), 1, "rate_limit must NOT reset axes")

        row.exemption_type = 'lockout'
        row.save()
        self.assertEqual(AccessAttempt.objects.filter(username='bob').count(), 0, "'lockout' must reset axes")

    def test_save_inactive_does_not_reset(self):
        from axes.models import AccessAttempt

        from nai_security.models import WhitelistedUser

        AccessAttempt.objects.create(
            username='bob',
            ip_address='9.9.9.9',
            user_agent='ua',
            failures_since_start=10,
        )
        WhitelistedUser.objects.create(user=self.user, exemption_type='all', is_active=False)

        self.assertEqual(
            AccessAttempt.objects.filter(username='bob').count(),
            1,
            "Inactive whitelist must NOT reset axes state",
        )
