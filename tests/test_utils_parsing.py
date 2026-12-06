from django.test import TestCase

from nai_security.utils import parse_user_agent


class ParseUserAgentTest(TestCase):
    def test_empty_string(self):
        result = parse_user_agent('')
        self.assertEqual(result['device_type'], 'unknown')
        self.assertEqual(result['browser'], '')
        self.assertEqual(result['os'], '')

    # Device type
    def test_desktop(self):
        ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0'
        self.assertEqual(parse_user_agent(ua)['device_type'], 'desktop')

    def test_mobile_android(self):
        ua = 'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Mobile Chrome/120.0'
        self.assertEqual(parse_user_agent(ua)['device_type'], 'mobile')

    def test_mobile_iphone(self):
        ua = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) AppleWebKit/605.1.15'
        self.assertEqual(parse_user_agent(ua)['device_type'], 'mobile')

    def test_tablet_ipad(self):
        ua = 'Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15'
        self.assertEqual(parse_user_agent(ua)['device_type'], 'tablet')

    # Browser
    def test_chrome(self):
        ua = 'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36'
        self.assertEqual(parse_user_agent(ua)['browser'], 'Chrome')

    def test_firefox(self):
        ua = 'Mozilla/5.0 (Windows NT 10.0; rv:121.0) Gecko/20100101 Firefox/121.0'
        self.assertEqual(parse_user_agent(ua)['browser'], 'Firefox')

    def test_safari(self):
        ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Safari/605.1.15'
        self.assertEqual(parse_user_agent(ua)['browser'], 'Safari')

    def test_edge(self):
        ua = 'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Edg/120.0'
        self.assertEqual(parse_user_agent(ua)['browser'], 'Edge')

    def test_opera(self):
        ua = 'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 OPR/106.0'
        self.assertEqual(parse_user_agent(ua)['browser'], 'Opera')

    # OS
    def test_windows(self):
        ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        self.assertEqual(parse_user_agent(ua)['os'], 'Windows')

    def test_macos(self):
        ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15'
        self.assertEqual(parse_user_agent(ua)['os'], 'macOS')

    def test_linux(self):
        ua = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36'
        self.assertEqual(parse_user_agent(ua)['os'], 'Linux')

    def test_android_os(self):
        ua = 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Mobile'
        self.assertEqual(parse_user_agent(ua)['os'], 'Android')

    def test_ios(self):
        ua = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15'
        self.assertEqual(parse_user_agent(ua)['os'], 'iOS')
