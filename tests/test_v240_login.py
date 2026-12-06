from unittest import mock

from django.contrib.auth import authenticate
from django.contrib.auth.signals import user_logged_in, user_login_failed
from django.contrib.sessions.backends.db import SessionStore
from django.core.exceptions import ValidationError
from django.test import RequestFactory, TestCase, override_settings

from nai_security import pwned
from nai_security.models import SecurityLog
from tests._middleware_base import User
from tests._v240 import FakeResponse, set_security

PASSWORD = 'password1'
DIGEST = pwned.sha1_hex(PASSWORD)


def _request(ip):
    request = RequestFactory().post('/login/')
    request.META['REMOTE_ADDR'] = ip
    return request


class CredentialStuffingTest(TestCase):
    def setUp(self):
        set_security(credential_stuffing_ips=3, credential_stuffing_window_minutes=60)

    def _fail(self, ip, username='victim'):
        user_login_failed.send(sender=__name__, credentials={'username': username}, request=_request(ip))

    def test_one_account_from_many_ips_is_logged_once(self):
        for ip in ('1.1.1.1', '2.2.2.2', '2.2.2.2', '3.3.3.3', '4.4.4.4'):
            self._fail(ip)
        row = SecurityLog.objects.get(action='CREDENTIAL_STUFFING')
        self.assertEqual(row.user_email, 'victim')

    def test_below_the_threshold_nothing_is_logged(self):
        self._fail('1.1.1.1')
        self._fail('2.2.2.2')
        self._fail('3.3.3.3', username='other')
        self.assertFalse(SecurityLog.objects.filter(action='CREDENTIAL_STUFFING').exists())


class BreachCountTest(TestCase):
    def test_finds_the_suffix_and_ignores_padding(self):
        body = f"{DIGEST[5:]}:42\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\n"
        with mock.patch('nai_security.pwned.requests.get', return_value=FakeResponse(text=body)) as get:
            self.assertEqual(pwned.breach_count(DIGEST), 42)
        self.assertTrue(get.call_args.args[0].endswith(f"/range/{DIGEST[:5]}"))
        self.assertEqual(get.call_args.kwargs['headers']['Add-Padding'], 'true')

    @override_settings(NAI_SECURITY_PWNED_TIMEOUT=0.5)
    def test_the_timeout_is_a_setting(self):
        with mock.patch('nai_security.pwned.requests.get', return_value=FakeResponse(text='')) as get:
            pwned.breach_count(DIGEST)
        self.assertEqual(get.call_args.kwargs['timeout'], 0.5)

    def test_api_down_is_unknown_not_clean(self):
        import requests

        with mock.patch('nai_security.pwned.requests.get', side_effect=requests.ConnectionError):
            self.assertIsNone(pwned.breach_count(DIGEST))

    def test_validator_refuses_a_breached_password(self):
        with mock.patch('nai_security.pwned.breach_count', return_value=3), self.assertRaises(ValidationError):
            pwned.PwnedPasswordValidator().validate(PASSWORD)


@override_settings(
    AUTHENTICATION_BACKENDS=['nai_security.pwned.PwnedPasswordBackend', 'django.contrib.auth.backends.ModelBackend']
)
class PwnedLoginTest(TestCase):
    def setUp(self):
        set_security(check_pwned_passwords=True)
        self.user = User.objects.create_user('u', email='u@example.com', password=PASSWORD)

    def _login(self, password=PASSWORD):
        request = _request('8.8.8.8')
        request.session = SessionStore()
        user = authenticate(request, username='u', password=password)
        if user:
            user_logged_in.send(sender=User, request=request, user=user)
        return request

    def test_a_breached_password_is_flagged_after_login(self):
        with mock.patch('nai_security.pwned.breach_count', return_value=7) as count:
            request = self._login()
        count.assert_called_once_with(DIGEST)
        self.assertEqual(request.session[pwned.SESSION_KEY], 7)
        self.assertEqual(SecurityLog.objects.get().action, 'PWNED_PASSWORD')

    def test_a_failed_login_never_calls_the_api(self):
        with mock.patch('nai_security.pwned.breach_count') as count:
            self._login('wrong')
        count.assert_not_called()

    def test_off_by_default(self):
        set_security(check_pwned_passwords=False)
        with mock.patch('nai_security.pwned.breach_count') as count:
            self._login()
        count.assert_not_called()

    def test_a_wrapped_request_never_breaks_the_login(self):
        class DrfLikeRequest:
            def __init__(self, inner):
                self._request = inner

            def __getattr__(self, name):
                return getattr(self._request, name)

        request = _request('8.8.8.8')
        request.session = SessionStore()
        user = authenticate(request, username='u', password=PASSWORD)
        with mock.patch('nai_security.pwned.breach_count', return_value=7):
            user_logged_in.send(sender=User, request=DrfLikeRequest(request), user=user)
        self.assertEqual(SecurityLog.objects.get().action, 'PWNED_PASSWORD')
