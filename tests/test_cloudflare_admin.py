"""Saving the Cloudflare settings: what is refused, and that nobody can lock themselves out."""

from io import StringIO

from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.forms.models import model_to_dict
from django.test import TestCase

from nai_security.access import HEADER
from nai_security.models import SecuritySettings
from nai_security.origin import HEADER as ORIGIN_HEADER
from nai_security.origin import origin_secret
from tests._access import AUD, TEAM, VISITOR, serves, token
from tests._middleware_base import User
from tests._v240 import set_security

URL = '/admin/nai_security/securitysettings/1/change/'
ACCESS = {'access_team_domain': TEAM, 'access_audiences': AUD}


class SettingsRulesTest(TestCase):
    def refused(self, **fields):
        with self.assertRaises(ValidationError) as ctx:
            SecuritySettings(**fields).full_clean()
        return set(ctx.exception.message_dict)

    def test_everything_starts_empty_and_off(self):
        row = SecuritySettings()
        values = (row.private_paths, row.access_team_domain, row.access_audiences, row.cloudflare_only)
        self.assertEqual(values, ('', '', '', False))

    def test_incomplete_or_wrong_values_are_refused(self):
        self.assertEqual(self.refused(private_paths='/x/'), {'access_team_domain', 'access_audiences'})
        self.assertEqual(self.refused(private_paths='x/', **ACCESS), {'private_paths'})
        for team in ('https://' + TEAM, 'example.com', 'evil.com/.cloudflareaccess.com', TEAM + '.evil.com'):
            self.assertEqual(self.refused(access_team_domain=team), {'access_team_domain'}, team)
        SecuritySettings(private_paths='/x/', **ACCESS).full_clean()


class LockoutTest(TestCase):
    def setUp(self):
        set_security()
        self.client.force_login(User.objects.create_superuser('root', 'r@ex.com', 'x'))

    def save(self, ip=VISITOR, headers=None, **changes):
        row = model_to_dict(SecuritySettings.objects.get(pk=1))
        data = {k: v for k, v in {**row, **changes}.items() if v is not None and v is not False}
        with serves('k1'):
            response = self.client.post(URL, data, REMOTE_ADDR=ip, headers=headers or {})
        return response.status_code == 302

    def test_cloudflare_only_needs_the_header_on_the_saving_request(self):
        self.assertFalse(self.save(cloudflare_only=True))
        self.assertFalse(SecuritySettings.objects.get().cloudflare_only)
        self.assertTrue(self.save(cloudflare_only=True, headers={ORIGIN_HEADER: origin_secret()}))
        self.assertTrue(SecuritySettings.objects.get().cloudflare_only)

    def test_hiding_this_page_needs_a_valid_token_on_the_saving_request(self):
        self.assertFalse(self.save(private_paths='/admin/', **ACCESS))
        self.assertFalse(self.save(private_paths='/admin/', headers={HEADER: token(signer='x')}, **ACCESS))
        self.assertTrue(self.save(private_paths='/admin/', headers={HEADER: token()}, **ACCESS))

    def test_other_private_pages_and_local_saves_need_nothing(self):
        self.assertTrue(self.save(private_paths='/docs/', **ACCESS))
        self.assertTrue(self.save(ip='127.0.0.1', cloudflare_only=True, private_paths='/admin/', **ACCESS))


class SecretCommandTest(TestCase):
    def test_it_prints_the_header_the_middleware_expects(self):
        out = StringIO()
        call_command('cloudflare_secret', stdout=out)
        self.assertIn(ORIGIN_HEADER, out.getvalue())
        self.assertIn(origin_secret(), out.getvalue())
