from django.test import TestCase

from nai_security.paths import is_dangerous_path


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
