import os
import subprocess
import sys

from django.conf import settings
from django.test import TestCase

from nai_security.conf import SPEC


class BareInstallTest(TestCase):
    """`pip install nai-security` with no extras must still boot Django."""

    def _import_admin_without(self, *blocked):
        required = {name: getattr(settings, name) for name in SPEC}
        code = (
            "import sys\n"
            f"BLOCKED = {blocked!r}\n"
            "class Blocker:\n"
            "    def find_spec(self, name, path=None, target=None):\n"
            "        if name.split('.')[0] in BLOCKED:\n"
            "            raise ImportError(name)\n"
            "sys.meta_path.insert(0, Blocker())\n"
            "from django.conf import settings\n"
            "settings.configure(\n"
            "    SECRET_KEY='x'*60, DEBUG=False,\n"
            "    INSTALLED_APPS=['django.contrib.contenttypes','django.contrib.auth',\n"
            "                    'django.contrib.admin','django.contrib.sessions',\n"
            "                    'django.contrib.messages','nai_security'],\n"
            "    DATABASES={'default':{'ENGINE':'django.db.backends.sqlite3','NAME':':memory:'}},\n"
            "    USE_TZ=True,\n"
            f"    **{required!r},\n"
            ")\n"
            "import django; django.setup()\n"
            "import nai_security.admin\n"
            "print('IMPORT_OK')\n"
        )
        env = {k: v for k, v in os.environ.items() if k != 'DJANGO_SETTINGS_MODULE'}
        return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, check=False)

    def test_admin_imports_without_import_export(self):
        result = self._import_admin_without("import_export")
        self.assertIn("IMPORT_OK", result.stdout, result.stderr[-800:])

    def test_admin_imports_without_unfold_or_import_export(self):
        result = self._import_admin_without("import_export", "unfold")
        self.assertIn("IMPORT_OK", result.stdout, result.stderr[-800:])

    def test_fallback_bases_are_distinct(self):
        from nai_security.admin import IMPORT_EXPORT_BASES

        self.assertEqual(len(set(IMPORT_EXPORT_BASES)), len(IMPORT_EXPORT_BASES))
