import contextlib
from unittest import mock

from django.core.cache import cache, caches

from nai_security.models import SecuritySettings

CACHE_METHODS = ('get', 'set', 'add', 'incr', 'delete', 'get_many', 'delete_many')


def set_security(**fields):
    SecuritySettings.objects.update_or_create(pk=1, defaults=fields)
    cache.clear()


@contextlib.contextmanager
def cache_down():
    """Every call on the cache backend raises, as a Redis client does with the server gone."""
    backend = caches['default']
    with contextlib.ExitStack() as stack:
        for name in CACHE_METHODS:
            stack.enter_context(mock.patch.object(backend, name, side_effect=ConnectionError('redis down')))
        yield


class FakeResponse:
    def __init__(self, payload=None, text='', status=200):
        self._payload, self.text, self.status_code = payload, text, status
        self.ok = status < 400

    def json(self):
        if self._payload is None:
            raise ValueError('not json')
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests

            raise requests.HTTPError(str(self.status_code))
