import re
from unittest import mock

from django.contrib import admin
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase

from nai_security import cache as soft
from nai_security.block_counts import RULE_KEY, UA_KEY
from nai_security.models import BlockedUserAgent, RateLimitRule


class BlocksColumnTest(TestCase):
    def setUp(self):
        root = get_user_model().objects.create_superuser('root', 'root@example.org', 'pw')
        self.client.force_login(root)

    def render(self, url, prefix):
        with (
            mock.patch.object(soft.cache, 'get_many', wraps=soft.cache.get_many) as get_many,
            mock.patch.object(soft.cache, 'get', wraps=soft.cache.get) as get,
        ):
            html = self.client.get(url).content.decode()
        reads = [list(c.args[0]) for c in get_many.call_args_list if any(k.startswith(prefix) for k in c.args[0])]
        self.assertEqual([c for c in get.call_args_list if str(c.args[0]).startswith(prefix)], [])
        return html, reads

    def test_a_page_of_user_agents_reads_its_buffered_counts_in_one_get_many(self):
        rows = [BlockedUserAgent.objects.create(pattern=f'bot{n}', block_type='contains') for n in range(4)]
        BlockedUserAgent.objects.filter(pk=rows[0].pk).update(block_count=7)
        cache.set(UA_KEY.format(rows[0].pk), 5, 3600)
        cache.set(UA_KEY.format(rows[2].pk), 3, 3600)
        html, reads = self.render('/admin/nai_security/blockeduseragent/', 'sec_ua_count:')
        self.assertEqual(len(reads), 1)
        self.assertCountEqual(reads[0], [UA_KEY.format(row.pk) for row in rows])
        self.assertCountEqual(re.findall(r'field-blocks[^>]*>(\d+)</td>', html), ['12', '0', '3', '0'])

    def test_rate_limit_rules_read_theirs_in_one_get_many_too(self):
        rules = [RateLimitRule.objects.create(name=f'r{n}', path_pattern=f'/api/{n}/') for n in range(3)]
        cache.set(RULE_KEY.format(rules[1].pk), 4, 3600)
        html, reads = self.render('/admin/nai_security/ratelimitrule/', 'sec_rl_blocks:')
        self.assertEqual(len(reads), 1)
        self.assertCountEqual(reads[0], [RULE_KEY.format(rule.pk) for rule in rules])
        self.assertCountEqual(re.findall(r'field-blocks[^>]*>(\d+)</td>', html), ['0', '4', '0'])

    def test_a_row_outside_a_changelist_falls_back_to_its_own_read(self):
        row = BlockedUserAgent.objects.create(pattern='zgrab', block_type='contains', block_count=2)
        cache.set(UA_KEY.format(row.pk), 6, 3600)
        self.assertEqual(admin.site._registry[BlockedUserAgent].blocks(row), 8)
