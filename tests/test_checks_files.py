import tempfile
from pathlib import Path

from django.test import SimpleTestCase, override_settings

from nai_security.checks_files import check_robots_disclosure


class RobotsDisclosureTest(SimpleTestCase):
    def _check(self, contents=None):
        with tempfile.TemporaryDirectory() as tmp:
            if contents is not None:
                (Path(tmp) / 'robots.txt').write_text(contents)
            with override_settings(STATICFILES_DIRS=[tmp], STATIC_ROOT=tmp, BASE_DIR=tmp):
                return check_robots_disclosure(None)

    def test_no_robots_file_is_silent(self):
        self.assertEqual(self._check(), [])

    def test_admin_prefix_is_reported(self):
        warnings = self._check("User-agent: *\nDisallow: /admin/\n")
        self.assertEqual([w.id for w in warnings], ['nai_security.W009'])
        self.assertIn('/admin/', warnings[0].msg)

    def test_dangerous_path_is_reported(self):
        warnings = self._check("User-agent: *\nDisallow: /backup.sql\nDisallow: /.git/\n")
        self.assertEqual(len(warnings), 1)
        self.assertIn('/backup.sql', warnings[0].msg)
        self.assertIn('/.git/', warnings[0].msg)

    def test_ordinary_disallow_entries_pass(self):
        self.assertEqual(self._check("User-agent: *\nDisallow: /cart/\nDisallow: /search\n"), [])

    def test_blanket_disallow_is_not_a_leak(self):
        self.assertEqual(self._check("User-agent: *\nDisallow: /\n"), [])

    def test_empty_robots_file_passes(self):
        self.assertEqual(self._check(""), [])
