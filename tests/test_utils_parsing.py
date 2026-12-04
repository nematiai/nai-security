from django.test import TestCase

from nai_security.paths import is_dangerous_path
from nai_security.utils import (
    parse_user_agent,
)

# ------------------------------------------------------------------
# get_client_ip
# ------------------------------------------------------------------


# ------------------------------------------------------------------
# parse_user_agent
# ------------------------------------------------------------------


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


class DangerousPathTest(TestCase):
    def test_prefixes(self):
        for path in (
            '/.git/config',
            '/.env.local',
            '/phpinfo.php',
            '/server-status',
            '/wp-config.php',
            '/web.config',
            '/id_rsa',
            '/.GIT/config',
        ):
            self.assertTrue(is_dangerous_path(path), path)

    def test_safe_paths(self):
        for path in ('/', '', '/admin/', '/accounts/login/', '/api/v1/health/', '/static/app.js', '/server-statusfoo'):
            self.assertFalse(is_dangerous_path(path), path)

    def test_normalization_defeats_equivalence_bypass(self):
        for path in (
            '//.git/config',
            '/./.git/config',
            '///.git',
            '/foo/../.git/config',
            '/.well-known/../.git/config',
        ):
            self.assertTrue(is_dangerous_path(path), path)

    def test_repeated_slashes_collapse_for_non_dot_prefixes(self):
        # posixpath.normpath preserves a leading '//', and the dot-segment rule
        # does not cover these — only the collapse does.
        for path in (
            '//server-status',
            '//server-info',
            '//phpinfo',
            '//wp-config.php',
            '//web.config',
            '//id_rsa',
            '///phpinfo.php',
        ):
            self.assertTrue(is_dangerous_path(path), path)

    def test_well_known_does_not_shelter_a_nested_dotfile(self):
        for path in ('/.well-known/.git/config', '/.well-known/.env', '/.well-known/../.git/config'):
            self.assertTrue(is_dangerous_path(path), path)

    def test_any_dotfile_segment_is_dangerous(self):
        for path in (
            '/.ssh/id_rsa',
            '/.npmrc',
            '/.bash_history',
            '/.aws/credentials',
            '/.idea/workspace.xml',
            '/.vscode/sftp.json',
            '/.gitlab-ci.yml',
            '/.dockerignore',
            '/.htaccess',
            '/.svn/entries',
            '/.DS_Store',
        ):
            self.assertTrue(is_dangerous_path(path), path)

    def test_backdoor_and_script_extensions(self):
        for path in (
            '/shell.php',
            '/c99.php',
            '/wso.php',
            '/cmd.jsp',
            '/backdoor.aspx',
            '/x.php5',
            '/y.phtml',
            '/z.cgi',
        ):
            self.assertTrue(is_dangerous_path(path), path)

    def test_backup_and_editor_leftovers(self):
        for path in ('/index.php.bak', '/settings.py.old', '/urls.py.swp', '/conf.orig', '/data.save', '/scratch.tmp'):
            self.assertTrue(is_dangerous_path(path), path)

    def test_database_dumps_and_key_material(self):
        for path in ('/db.sql', '/app.sqlite3', '/data.db', '/server.key', '/cert.pem'):
            self.assertTrue(is_dangerous_path(path), path)

    def test_log_files(self):
        for path in ('/error.log', '/logs/django.log', '/var/debug.log'):
            self.assertTrue(is_dangerous_path(path), path)

    def test_root_level_archives_are_blocked(self):
        for path in ('/backup.zip', '/site.tar.gz', '/dump.tgz', '/old.7z'):
            self.assertTrue(is_dangerous_path(path), path)

    def test_nested_archives_are_ordinary_downloads(self):
        for path in ('/media/user/report.zip', '/downloads/manual.tar.gz', '/exports/2026/data.zip'):
            self.assertFalse(is_dangerous_path(path), path)

    def test_suffix_rule_does_not_catch_lookalike_routes(self):
        for path in ('/blog/my-old-post/', '/catalog/', '/api/logs/', '/changelog', '/static/app.css', '/keyboard/'):
            self.assertFalse(is_dangerous_path(path), path)

    def test_well_known_stays_reachable(self):
        self.assertFalse(is_dangerous_path('/.well-known'))
        self.assertFalse(is_dangerous_path('/.well-known/acme-challenge/token'))
