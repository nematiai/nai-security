"""The README's allauth signup checks, run against the installed allauth."""

import json
import re
from pathlib import Path
from unittest import mock

from allauth.account.forms import AddEmailForm, LoginForm, ResetPasswordForm
from allauth.account.forms import SignupForm as AccountSignupForm
from allauth.account.internal.emailkit import valid_email_or_none
from allauth.core import context
from allauth.headless.account.inputs import SignupInput as HeadlessSignupInput
from allauth.headless.socialaccount.inputs import SignupInput as HeadlessSocialSignupInput
from allauth.socialaccount.forms import SignupForm as SocialSignupForm
from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.core import mail
from django.test import RequestFactory, TestCase

from nai_security.models import BlockedDomain, SecurityLog
from nai_security.signup import record_signup_attempt
from tests._response import configure
from tests.allauth import readme_forms
from tests.allauth.readme_forms import SignupChecks

README = Path(__file__).resolve().parents[2] / 'README.md'
RECORD = 'tests.allauth.readme_forms.record_signup_attempt'
EMAIL = 'new.user@example.org'
REFUSED = 'We could not create an account with this email address.'


def captcha_logs():
    return SecurityLog.objects.filter(action='CAPTCHA_FAIL').count()


class ReadmeCopyTest(TestCase):
    def test_the_helper_is_the_readme_code_verbatim(self):
        blocks = re.findall(r'```python\n(.*?)```', README.read_text(), re.DOTALL)
        source = Path(readme_forms.__file__).read_text()
        self.assertIn(source, blocks)


class OnlySignupFormsInheritTest(TestCase):
    def test_every_signup_form_and_no_other_form_inherits_the_checks(self):
        for form in (AccountSignupForm, SocialSignupForm, HeadlessSignupInput, HeadlessSocialSignupInput):
            self.assertTrue(issubclass(form, SignupChecks), form)
        for form in (ResetPasswordForm, AddEmailForm, LoginForm):
            self.assertFalse(issubclass(form, SignupChecks), form)


class SignupRefusedTest(TestCase):
    def signup(self, token=''):
        data = {'email': EMAIL, 'password1': 'a-long-pass-phrase-42', 'cf-turnstile-response': token}
        with mock.patch(RECORD, wraps=record_signup_attempt) as record:
            response = self.client.post('/accounts/signup/', data)
        self.assertContains(response, REFUSED)
        self.assertFalse(get_user_model().objects.filter(email=EMAIL).exists())
        record.assert_called_once_with(EMAIL, '127.0.0.1', success=False)

    def test_a_blocked_domain_is_refused_and_recorded(self):
        BlockedDomain.objects.create(domain='example.org', domain_type='spam')
        self.signup()

    def test_a_velocity_block_is_refused_and_recorded(self):
        configure(signup_velocity_enabled=True, signup_global_limit=1, signup_velocity_action='block')
        record_signup_attempt('earlier@example.net', '198.51.100.7', success=False)
        self.signup()
        self.assertTrue(SecurityLog.objects.filter(action='SIGNUP_VELOCITY').exists())

    def test_a_failed_captcha_is_refused_recorded_and_logged(self):
        configure(captcha_enabled=True, captcha_mode='always')
        self.signup(token='bad')
        self.assertEqual(captcha_logs(), 1)

    def test_a_headless_signup_runs_the_same_checks(self):
        BlockedDomain.objects.create(domain='example.org', domain_type='spam')
        body = json.dumps({'email': EMAIL, 'password': 'a-long-pass-phrase-42'})
        response = self.client.post('/_allauth/browser/v1/auth/signup', body, content_type='application/json')
        self.assertEqual(response.status_code, 400)
        self.assertIn(REFUSED, response.content.decode())
        self.assertFalse(get_user_model().objects.filter(email=EMAIL).exists())


class OtherFlowsUntouchedTest(TestCase):
    def setUp(self):
        configure(captcha_enabled=True, captcha_mode='always')
        get_user_model().objects.create_user('alice', 'alice@example.org', 'a-long-pass-phrase-42')

    def test_a_password_reset_is_not_refused_and_logs_no_captcha_failure(self):
        response = self.client.post('/accounts/password/reset/', {'email': 'alice@example.org'})
        self.assertRedirects(response, '/accounts/password/reset/done/', fetch_redirect_response=False)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(captcha_logs(), 0)

    def test_social_login_keeps_the_provider_email(self):
        request = RequestFactory().get('/accounts/google/login/callback/')
        request.user = AnonymousUser()
        with context.request_context(request):
            self.assertEqual(valid_email_or_none('alice@example.org'), 'alice@example.org')
        self.assertEqual(captcha_logs(), 0)


class SignupAcceptedTest(TestCase):
    def test_a_successful_signup_is_recorded_as_a_success(self):
        configure(captcha_enabled=True, captcha_mode='always')
        data = {'email': EMAIL, 'password1': 'a-long-pass-phrase-42', 'cf-turnstile-response': 'good'}
        with mock.patch(RECORD, wraps=record_signup_attempt) as record:
            response = self.client.post('/accounts/signup/', data)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(get_user_model().objects.filter(email=EMAIL).exists())
        record.assert_called_once_with(EMAIL, '127.0.0.1', success=True)
