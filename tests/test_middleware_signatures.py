from django.core.cache import cache

from nai_security.models import SecurityLog, SecuritySettings
from tests._middleware_base import SecurityMiddlewareBaseTest


def _set(**flags):
    settings = SecuritySettings.get_settings()
    for name, value in flags.items():
        setattr(settings, name, value)
    settings.save()
    cache.clear()


class SignatureDetectionTest(SecurityMiddlewareBaseTest):
    """Default is log-only: a match is recorded, the request still runs."""

    def test_match_is_logged_but_not_blocked_by_default(self):
        request = self._make_request(path='/search/?q=1%27+OR+%271%27%3D%271')
        self.assertEqual(self.middleware(request).status_code, 200)
        log = SecurityLog.objects.get(action='SIGNATURE_MATCH')
        self.assertEqual(log.details, 'SQLI_BOOLEAN')
        self.assertEqual(log.severity, 'high')

    def test_blocking_mode_returns_403(self):
        _set(signature_blocking_enabled=True)
        request = self._make_request(path='/search/?q=1+UNION+SELECT+pw')
        self.assertEqual(self.middleware(request).status_code, 403)
        self.assertTrue(SecurityLog.objects.filter(details='SQLI_UNION').exists())

    def test_detection_can_be_turned_off(self):
        _set(signature_detection_enabled=False)
        request = self._make_request(path='/search/?q=1+UNION+SELECT+pw')
        self.assertEqual(self.middleware(request).status_code, 200)
        self.assertFalse(SecurityLog.objects.filter(action='SIGNATURE_MATCH').exists())

    def test_clean_request_logs_nothing(self):
        request = self._make_request(path='/articles/?page=2')
        self.assertEqual(self.middleware(request).status_code, 200)
        self.assertFalse(SecurityLog.objects.filter(action='SIGNATURE_MATCH').exists())

    def test_exempt_path_is_not_scanned(self):
        request = self._make_request(path='/health/?q=1+UNION+SELECT+pw')
        self.assertEqual(self.middleware(request).status_code, 200)
        self.assertFalse(SecurityLog.objects.filter(action='SIGNATURE_MATCH').exists())

    def test_signature_exempt_paths_are_not_scanned(self):
        _set(signature_blocking_enabled=True, signature_exempt_paths='/api/v1/tests/\n')
        self.assertEqual(
            self.middleware(self._make_request(path='/api/v1/tests/run?q=1+UNION+SELECT+pw')).status_code, 200
        )
        self.assertEqual(self.middleware(self._make_request(path='/api/v1/other?q=1+UNION+SELECT+pw')).status_code, 403)
