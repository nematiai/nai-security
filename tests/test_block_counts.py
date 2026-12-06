from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase, override_settings

from nai_security.block_counts import (
    RULE_KEY,
    UA_KEY,
    buffered,
    flush_block_counts,
    increment_block_count,
    increment_ua_block_count,
)
from nai_security.models import BlockedUserAgent, RateLimitRule


def total(row, template):
    row.refresh_from_db()
    return row.block_count + buffered(template, row.pk)


class BlockCountTest(TestCase):
    def setUp(self):
        cache.clear()
        self.pattern = BlockedUserAgent.objects.create(pattern='zgrab', block_type='contains')

    def test_counts_under_the_threshold_reach_the_database(self):
        for _ in range(5):
            increment_ua_block_count(self.pattern.pk)
        self.assertEqual(total(self.pattern, UA_KEY), 5)
        self.assertEqual(flush_block_counts(), 4)
        cache.delete(UA_KEY.format(self.pattern.pk))
        self.pattern.refresh_from_db()
        self.assertEqual(self.pattern.block_count, 5)

    @override_settings(NAI_SECURITY_BLOCK_COUNT_FLUSH_SECONDS=300)
    def test_traffic_flushes_at_most_once_per_interval(self):
        key = UA_KEY.format(self.pattern.pk)
        increment_ua_block_count(self.pattern.pk)
        for _ in range(3):
            increment_ua_block_count(self.pattern.pk)
        self.pattern.refresh_from_db()
        self.assertEqual((self.pattern.block_count, cache.get(key)), (1, 3))
        cache.delete(f"{key}:flushed")
        increment_ua_block_count(self.pattern.pk)
        self.pattern.refresh_from_db()
        self.assertEqual((self.pattern.block_count, cache.get(key)), (5, 0))

    @override_settings(NAI_SECURITY_BLOCK_COUNT_FLUSH_THRESHOLD=3)
    def test_the_flush_threshold_is_a_setting(self):
        cache.set(f"{UA_KEY.format(self.pattern.pk)}:flushed", 1, 300)
        for _ in range(3):
            increment_ua_block_count(self.pattern.pk)
        self.pattern.refresh_from_db()
        self.assertEqual(self.pattern.block_count, 3)

    def test_the_threshold_flush_and_the_task_never_double_count(self):
        key = UA_KEY.format(self.pattern.pk)
        cache.set(f"{key}:flushed", 1, 300)
        cache.set(key, 99, 3600)
        increment_ua_block_count(self.pattern.pk, flush_threshold=100)
        self.assertEqual(flush_block_counts(), 0)
        increment_ua_block_count(self.pattern.pk, flush_threshold=100)
        self.assertEqual(total(self.pattern, UA_KEY), 101)
        self.assertEqual(self.pattern.block_count, 100)

    def test_a_threshold_hit_during_another_flush_waits_for_the_next_flush(self):
        key = UA_KEY.format(self.pattern.pk)
        cache.set(f"{key}:flushed", 1, 300)
        cache.set(key, 99, 3600)
        cache.add(f"{key}:flushing", 1, 30)
        increment_ua_block_count(self.pattern.pk, flush_threshold=100)
        self.pattern.refresh_from_db()
        self.assertEqual((self.pattern.block_count, cache.get(key)), (0, 100))
        cache.delete(f"{key}:flushing")
        self.assertEqual(flush_block_counts(), 100)
        self.assertEqual(total(self.pattern, UA_KEY), 100)

    def test_overlapping_flushes_never_double_count(self):
        from unittest import mock

        from nai_security import block_counts

        key = UA_KEY.format(self.pattern.pk)
        cache.set(f"{key}:flushed", 1, 300)
        cache.set(key, 99, 3600)
        read = block_counts.cache.get_many

        def stale_read(keys):
            seen = read(keys)
            if key in keys:
                increment_ua_block_count(self.pattern.pk, flush_threshold=100)
            return seen

        with mock.patch.object(block_counts.cache, 'get_many', side_effect=stale_read):
            flush_block_counts()
        self.assertGreaterEqual(cache.get(key), 0)
        self.assertEqual(total(self.pattern, UA_KEY), 100)

    def test_rate_limit_rules_are_flushed_too(self):
        rule = RateLimitRule.objects.create(name='api', path_pattern='/api/')
        cache.set(f"{RULE_KEY.format(rule.pk)}:flushed", 1, 300)
        for _ in range(3):
            increment_block_count(RateLimitRule, rule.pk, RULE_KEY.format(rule.pk))
        flush_block_counts()
        rule.refresh_from_db()
        self.assertEqual(rule.block_count, 3)

    def test_a_counter_that_expired_mid_flush_is_still_persisted(self):
        from unittest import mock

        from nai_security import block_counts

        key = UA_KEY.format(self.pattern.pk)
        with mock.patch.object(
            block_counts.cache, 'get_many', side_effect=lambda keys: {k: 3 for k in keys if k == key}
        ):
            self.assertEqual(flush_block_counts(), 3)
        self.pattern.refresh_from_db()
        self.assertEqual(self.pattern.block_count, 3)

    def test_a_hit_that_recreates_an_expired_counter_mid_flush_is_kept(self):
        from unittest import mock

        from nai_security import block_counts

        key = UA_KEY.format(self.pattern.pk)
        cache.set(f"{key}:flushed", 1, 300)
        cache.set(key, 3, 3600)

        def expired_then_hit(_key):
            cache.delete(key)
            increment_ua_block_count(self.pattern.pk)

        with mock.patch.object(block_counts.cache, 'get', side_effect=expired_then_hit):
            self.assertEqual(flush_block_counts(), 3)
        self.assertEqual(cache.get(key), 1)
        self.assertEqual(total(self.pattern, UA_KEY), 4)

    def test_the_admin_shows_persisted_plus_buffered(self):
        admin = get_user_model().objects.create_superuser('root', 'root@example.org', 'pw')
        self.client.force_login(admin)
        BlockedUserAgent.objects.filter(pk=self.pattern.pk).update(block_count=7)
        cache.set(UA_KEY.format(self.pattern.pk), 5, 3600)
        response = self.client.get('/admin/nai_security/blockeduseragent/')
        self.assertRegex(response.content.decode(), r'field-blocks[^>]*>12</td>')
