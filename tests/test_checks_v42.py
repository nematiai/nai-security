from django.test import SimpleTestCase, TestCase, override_settings

from nai_security.checks_scrapers import check_scraper_rules
from nai_security.checks_settings import (
    check_csrf_trusted_origins,
    check_password_validators,
    check_proxy_ssl_header,
)
from tests._v240 import set_security

VALIDATORS = [{'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'}]


def ids(warnings):
    return [w.id for w in warnings]


class SettingsChecksTest(SimpleTestCase):
    @override_settings(AUTH_PASSWORD_VALIDATORS=[])
    def test_no_password_validators(self):
        self.assertEqual(ids(check_password_validators(None)), ['nai_security.W030'])

    @override_settings(AUTH_PASSWORD_VALIDATORS=VALIDATORS)
    def test_password_validators_set(self):
        self.assertEqual(check_password_validators(None), [])

    def test_loose_trusted_origins(self):
        for origins, expected in (
            (['https://app.example.com', 'https://*.example.com'], []),
            (['http://localhost:3000', 'http://127.0.0.1:8000', 'http://app.localhost'], []),
            (['http://app.example.com'], ['nai_security.W031']),
            (['https://*.com'], ['nai_security.W031']),
        ):
            with self.subTest(origins=origins), override_settings(CSRF_TRUSTED_ORIGINS=origins):
                self.assertEqual(ids(check_csrf_trusted_origins(None)), expected)

    @override_settings(SECURE_PROXY_SSL_HEADER=('HTTP_X_FORWARDED_PROTO', 'https'), NAI_SECURITY_TRUST_PROXY_HEADERS=0)
    def test_proxy_ssl_header_without_a_proxy(self):
        self.assertEqual(ids(check_proxy_ssl_header(None)), ['nai_security.W032'])

    @override_settings(SECURE_PROXY_SSL_HEADER=None)
    def test_no_proxy_ssl_header(self):
        self.assertEqual(check_proxy_ssl_header(None), [])


class ScraperChecksTest(TestCase):
    def test_quiet_while_off(self):
        self.assertEqual(check_scraper_rules(None), [])

    def test_a_rule_without_exempt_paths(self):
        set_security(block_scraper_tools=True)
        self.assertEqual(ids(check_scraper_rules(None)), ['nai_security.W033'])
        set_security(scraper_exempt_paths='/api/\n')
        self.assertEqual(check_scraper_rules(None), [])

    @override_settings(NAI_SECURITY_GEOIP_ASN_PATH='')
    def test_hosting_pages_without_the_asn_database(self):
        set_security(block_hosting_pages=True, verify_crawlers=True, scraper_exempt_paths='/api/\n')
        self.assertEqual(ids(check_scraper_rules(None)), ['nai_security.W034'])
