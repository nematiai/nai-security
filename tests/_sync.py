from django.core.cache import cache
from django.test import TestCase

from nai_security.models import SecuritySettings

REQUESTS_GET = 'requests.get'


class _Response:
    def __init__(self, text='', ok=True):
        self.text = text
        self._ok = ok

    def raise_for_status(self):
        if not self._ok:
            raise RuntimeError('502')


class SyncBaseTest(TestCase):
    """get_settings() caches the singleton for 5 minutes; a rollback does not evict it."""

    def setUp(self):
        cache.clear()
        self.settings_row = SecuritySettings.get_settings()
        self.settings_row.sync_disposable_domains = True
        self.settings_row.sync_bad_bots = True
        self.settings_row.save()
        cache.clear()

    def tearDown(self):
        cache.clear()
