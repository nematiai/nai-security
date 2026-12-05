import tempfile
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import DatabaseError
from django.test import TestCase, override_settings

from nai_security.checks import check_geoip_database, check_trusted_proxy_depth
from nai_security.models import (
    SecuritySettings,
)

User = get_user_model()


def _ids(warnings):
    return [w.id for w in warnings]


class PerimeterDeployCheckTest(TestCase):
    def test_warns_when_trust_proxy_headers_is_unset(self):
        result = check_trusted_proxy_depth(None)
        self.assertEqual(_ids(result), ['nai_security.W007'])
        self.assertIn('unset', result[0].msg)

    @override_settings(
        NAI_SECURITY_TRUST_PROXY_HEADERS=1,
        NAI_SECURITY_APPROVED_PROXIES=['127.0.0.0/8'],
    )
    def test_silent_when_set_to_a_proxy_count(self):
        self.assertEqual(check_trusted_proxy_depth(None), [])

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS=1)
    def test_warns_when_a_proxy_count_has_no_approved_proxy_list(self):
        """A count alone still takes the chain from whatever peer arrives; without a
        list only loopback and private ranges are approved, which silently drops a
        public load balancer to resolving every client as itself."""
        result = check_trusted_proxy_depth(None)
        self.assertEqual(_ids(result), ['nai_security.W007'])
        self.assertIn('NAI_SECURITY_APPROVED_PROXIES', result[0].msg)

    @override_settings(NAI_SECURITY_TRUST_PROXY_HEADERS='yes')
    def test_warns_on_a_bogus_proxy_count(self):
        result = check_trusted_proxy_depth(None)
        self.assertEqual(_ids(result), ['nai_security.W007'])
        self.assertIn('not a proxy count', result[0].msg)

    def test_warns_when_country_rules_are_on_without_a_geoip_database(self):
        self.assertEqual(_ids(check_geoip_database(None)), ['nai_security.W008'])

    def test_silent_when_country_rules_are_off(self):
        row = SecuritySettings.get_settings()
        row.country_blocking_enabled = False
        row.country_whitelist_mode = False
        row.save()
        self.assertEqual(check_geoip_database(None), [])

    def test_silent_when_the_geoip_database_is_readable(self):
        with tempfile.NamedTemporaryFile(suffix='.mmdb') as db, override_settings(GEOIP_PATH=db.name):
            self.assertEqual(check_geoip_database(None), [])

    def test_both_run_under_check_deploy(self):
        from django.core.checks import registry

        names = {c.__name__ for c in registry.registry.get_checks(include_deployment_checks=True)}
        self.assertLessEqual({'check_trusted_proxy_depth', 'check_geoip_database'}, names)

    def test_survives_an_unreachable_cache_and_database(self):
        """`check --deploy` in an isolated container reaches neither Redis nor the DB;
        a cache error used to escape the DatabaseError guard and abort every check."""
        with (
            patch('nai_security.models.security_settings.cache.get', side_effect=ConnectionError),
            patch.object(SecuritySettings.objects, 'filter', side_effect=DatabaseError),
        ):
            self.assertEqual(check_geoip_database(None), [])


class SettingsCacheOutageTest(TestCase):
    def test_reads_the_database_when_the_cache_is_down(self):
        SecuritySettings.objects.create(pk=1, auto_block_ip_threshold=42)
        with (
            patch('nai_security.models.security_settings.cache.get', side_effect=ConnectionError),
            patch('nai_security.models.security_settings.cache.set', side_effect=ConnectionError),
        ):
            self.assertEqual(SecuritySettings.get_settings().auto_block_ip_threshold, 42)
