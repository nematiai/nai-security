from unittest.mock import patch

from django.core.cache import cache
from django.http import HttpResponse, StreamingHttpResponse
from django.test import RequestFactory, TestCase

from nai_security.middleware import PassiveScanMiddleware
from nai_security.middleware.passive import scan_body, scan_headers
from nai_security.models import SecurityLog, SecuritySettings

SAFE_HEADERS = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin',
    'Content-Security-Policy': "default-src 'self'",
}


class ScanBodyTest(TestCase):
    def test_finds_each_leak_class(self):
        cases = {
            'INTERNAL_IP': 'upstream 10.0.3.14 timed out',
            'DBMS_ERROR': 'You have an error in your SQL syntax near',
            'STACK_TRACE': 'Traceback (most recent call last):',
            'PRIVATE_KEY': '-----BEGIN RSA PRIVATE KEY-----',
            'SECRET_IN_COMMENT': '<!-- api_key: abc123 -->',
        }
        for rule_id, body in cases.items():
            with self.subTest(rule_id):
                self.assertIn(rule_id, scan_body(body))

    def test_ordinary_page_is_clean(self):
        self.assertEqual(scan_body('<h1>Welcome</h1><p>Public IP 8.8.8.8</p>'), [])


class ScanHeadersTest(TestCase):
    def test_missing_headers_are_named(self):
        response = HttpResponse('<h1>hi</h1>', content_type='text/html')
        result = scan_headers(response)
        self.assertTrue(result.startswith('MISSING_HEADERS:'))
        self.assertIn('Content-Security-Policy', result)

    def test_complete_headers_pass(self):
        response = HttpResponse('<h1>hi</h1>', content_type='text/html')
        for name, value in SAFE_HEADERS.items():
            response[name] = value
        self.assertIsNone(scan_headers(response))


class PassiveScanMiddlewareTest(TestCase):
    def setUp(self):
        self.factory = RequestFactory()
        SecuritySettings.get_settings()
        cache.clear()

    def _run(self, response):
        request = self.factory.get('/page/')
        request.META['REMOTE_ADDR'] = '8.8.8.8'
        return PassiveScanMiddleware(lambda r: response)(request)

    def _html(self, body):
        response = HttpResponse(body, content_type='text/html')
        for name, value in SAFE_HEADERS.items():
            response[name] = value
        return response

    def test_leak_is_logged(self):
        self._run(self._html('<p>Traceback (most recent call last):</p>'))
        log = SecurityLog.objects.get(action='PASSIVE_ALERT')
        self.assertIn('STACK_TRACE', log.details)
        self.assertEqual(log.severity, 'high')

    def test_response_is_never_modified(self):
        response = self._run(self._html('<p>-----BEGIN RSA PRIVATE KEY-----</p>'))
        self.assertIn(b'PRIVATE KEY', response.content)
        self.assertEqual(response.status_code, 200)

    def test_clean_page_logs_nothing(self):
        self._run(self._html('<h1>Welcome</h1>'))
        self.assertFalse(SecurityLog.objects.exists())

    def test_missing_headers_are_reported(self):
        self._run(HttpResponse('<h1>hi</h1>', content_type='text/html'))
        log = SecurityLog.objects.get(action='PASSIVE_ALERT')
        self.assertIn('MISSING_HEADERS', log.details)
        self.assertEqual(log.severity, 'low')

    def test_non_text_response_is_skipped(self):
        self._run(HttpResponse(b'\x89PNG-----BEGIN RSA PRIVATE KEY-----', content_type='image/png'))
        self.assertFalse(SecurityLog.objects.exists())

    def test_streaming_response_is_skipped(self):
        streaming = StreamingHttpResponse(iter([b'Traceback (most recent call last):']))
        streaming['Content-Type'] = 'text/html'
        self._run(streaming)
        self.assertFalse(SecurityLog.objects.exists())

    def test_disabled_setting_skips_the_scan(self):
        settings = SecuritySettings.get_settings()
        settings.passive_scan_enabled = False
        settings.save()
        cache.clear()
        self._run(self._html('<p>Traceback (most recent call last):</p>'))
        self.assertFalse(SecurityLog.objects.exists())

    def test_scan_failure_never_breaks_the_response(self):
        with patch('nai_security.middleware.passive.scan_body', side_effect=RuntimeError('boom')):
            response = self._run(self._html('<h1>hi</h1>'))
        self.assertEqual(response.status_code, 200)
        self.assertFalse(SecurityLog.objects.exists())
