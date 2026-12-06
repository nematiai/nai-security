import unittest
from unittest import mock

from django.contrib.auth.signals import user_logged_in
from django.test import RequestFactory, TestCase, override_settings

from nai_security.models import AutomatedAction, BlockedDomain, LoginHistory, SecurityLog, SecuritySettings
from nai_security.response import evaluate_account
from nai_security.response.hooks import sweep_recent_accounts
from nai_security.response.scoring import score_account
from tests._response import IP, configure, make_user, reset, risky
from tests.test_signup_velocity import HAVE_PSL

ALERT = 'nai_security.response.actions.send_alert'


def verified(user):
    return user.first_name == 'verified'


def flat_ten(ctx):
    return 10, "custom signal"


def score(user, ip=None):
    return score_account(user, SecuritySettings.get_settings(), signup_ip=ip)


class ScoringTest(TestCase):
    def setUp(self):
        reset()

    def test_a_clean_account_scores_zero(self):
        self.assertEqual(score(make_user(domain='company.io')), (0, []))

    def test_blocked_domain_and_signup_burst(self):
        total, reasons = score(risky(make_user()))
        self.assertEqual(total, 80)
        self.assertIn("email domain is blocked (spam, added after signup)", reasons)
        self.assertIn("signed up during a velocity trip for its email domain", reasons)

    def test_a_global_trip_or_another_domain_is_no_burst(self):
        SecurityLog.log_event(
            ip_address=IP, action='SIGNUP_VELOCITY', path='signup', details="global ... domain=spam.io"
        )
        SecurityLog.log_event(
            ip_address=IP, action='SIGNUP_VELOCITY', path='signup', details="domain ... domain=xspam.io"
        )
        self.assertEqual(score(make_user())[0], 0)

    def test_a_parent_blocked_with_its_subdomains_scores_a_subdomain_user(self):
        user = make_user(domain='x9.evil.io')
        BlockedDomain.objects.create(domain='evil.io', domain_type='spam')
        self.assertEqual(score(user)[0], 0)
        BlockedDomain.objects.filter(domain='evil.io').update(include_subdomains=True)
        self.assertEqual(score(user), (50, ["email domain is blocked (spam, added after signup)"]))

    @unittest.skipUnless(HAVE_PSL, 'needs nai-security[psl]')
    def test_a_burst_is_matched_on_the_registrable_domain(self):
        risky(make_user('bot', domain='x1.evil.io'), domain='evil.io')
        user = make_user(domain='x9.evil.io')
        self.assertEqual(score(user)[1], ["signed up during a velocity trip for its email domain"])

    @override_settings(NAI_SECURITY_EMAIL_VERIFIED_CHECK='tests.test_risk_scoring.verified')
    def test_an_undeliverable_domain_scores_more_when_marked_verified(self):
        self.assertEqual(score(make_user('a', domain='qa.test'))[0], 30)
        self.assertEqual(score(make_user('b', domain='qa.test', first_name='verified'))[0], 70)

    def test_logins_from_many_countries(self):
        user = make_user(domain='company.io')
        for country in ('US', 'NL', 'DE'):
            LoginHistory.objects.create(user=user, ip_address=IP, country_code=country)
        total, reasons = score(user)
        self.assertEqual((total, reasons), (30, ["logins from 3 countries in 24 h"]))

    def test_suspicious_logins_are_capped(self):
        user = make_user(domain='company.io')
        for _ in range(5):
            LoginHistory.objects.create(user=user, ip_address=IP, is_suspicious=True)
        self.assertEqual(score(user)[0], 45)

    def test_captcha_failures_from_the_signup_ip(self):
        user = make_user(domain='company.io')
        SecurityLog.log_event(ip_address=IP, action='CAPTCHA_FAIL', path='signup', details='invalid-input-response')
        self.assertEqual(score(user, ip=IP)[1], ["1 CAPTCHA failures from the signup IP"])
        self.assertEqual(score(user)[0], 0)

    @override_settings(
        NAI_SECURITY_RISK_SIGNALS=['tests.test_risk_scoring.flat_ten', 'nai_security.response.scoring.blocked_domain'],
        NAI_SECURITY_RISK_POINTS={'blocked_domain': 5},
    )
    def test_signals_and_points_are_pluggable(self):
        self.assertEqual(score(risky(make_user()))[0], 15)

    @override_settings(
        NAI_SECURITY_RISK_SIGNALS=['tests.test_risk_scoring.missing', 'tests.test_risk_scoring.flat_ten']
    )
    def test_a_broken_signal_is_skipped(self):
        self.assertEqual(score(make_user())[0], 10)


class EvaluationHooksTest(TestCase):
    def setUp(self):
        reset()

    def test_off_by_default(self):
        configure(auto_response_enabled=False)
        self.assertIsNone(evaluate_account(risky(make_user())))
        self.assertFalse(AutomatedAction.objects.exists())

    def test_a_login_is_scored(self):
        user = risky(make_user())
        request = RequestFactory().get('/')
        request.META['REMOTE_ADDR'] = IP
        with mock.patch(ALERT):
            user_logged_in.send(sender=type(user), request=request, user=user)
        self.assertEqual(AutomatedAction.objects.get().source, 'login')

    def test_the_sweep_rescores_recent_accounts_only(self):
        risky(make_user('recent'))
        risky(make_user('old', joined_hours_ago=24 * 30))
        with mock.patch(ALERT):
            result = sweep_recent_accounts()
        self.assertEqual((result['scanned'], result['acted']), (1, 1))
        self.assertEqual(AutomatedAction.objects.get().source, 'sweep')
