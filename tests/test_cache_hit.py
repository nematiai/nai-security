from unittest import mock

from django.core.cache import cache, caches
from django.test import SimpleTestCase

from nai_security.cache import hit
from tests._v240 import cache_down


class HitTest(SimpleTestCase):
    def setUp(self):
        cache.clear()
        self.backend = caches['default']

    def test_a_new_key_counts_one_and_add_sets_its_ttl(self):
        with mock.patch.object(self.backend, 'add', wraps=self.backend.add) as add:
            self.assertEqual(hit('k', 60), 1)
        add.assert_called_once_with('k', 1, 60)

    def test_an_existing_key_counts_up_without_resetting_its_ttl(self):
        cache.set('k', 4, 30)
        expires = self.backend._expire_info[self.backend.make_key('k')]
        self.assertEqual(hit('k', 60), 5)
        self.assertEqual(self.backend._expire_info[self.backend.make_key('k')], expires)

    def test_a_key_that_expires_between_add_and_incr_starts_again_at_one(self):
        cache.set('k', 4, 60)

        def expired(key, *args, **kwargs):
            cache.delete(key)
            raise ValueError(key)

        with mock.patch.object(self.backend, 'incr', side_effect=expired):
            self.assertEqual(hit('k', 60), 1)
        self.assertEqual(cache.get('k'), 1)

    def test_losing_both_races_fails_open_with_zero(self):
        cache.set('k', 4, 60)
        with mock.patch.object(self.backend, 'incr', side_effect=ValueError('k')):
            self.assertEqual(hit('k', 60), 0)

    def test_a_cache_that_is_down_counts_zero(self):
        with cache_down():
            self.assertEqual(hit('k', 60), 0)
