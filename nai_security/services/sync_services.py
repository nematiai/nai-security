import logging

from django.utils import timezone

from ..models import BlockedDomain, BlockedUserAgent, SecuritySettings
from .bad_bots import DEFAULT_BAD_BOTS as _DEFAULT_BAD_BOTS
from .feeds import feed_timeout

logger = logging.getLogger(__name__)


def _record_sync_time() -> None:
    """get_settings() no longer creates the row, so a bare update() matches nothing."""
    SecuritySettings.objects.update_or_create(pk=1, defaults={'last_sync_at': timezone.now()})


class DisposableDomainSync:
    """Sync disposable email domains from public lists."""

    SOURCES = (
        'https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf',
    )

    @classmethod
    def sync(cls) -> dict:
        """
        Sync disposable domains from public sources.
        Returns summary of actions.
        """
        settings = SecuritySettings.get_settings()

        if not settings.sync_disposable_domains:
            return {'status': 'disabled', 'added': 0}

        all_domains = set()

        for source_url in cls.SOURCES:
            try:
                import requests

                response = requests.get(source_url, timeout=feed_timeout())
                response.raise_for_status()

                domains = [
                    entry
                    for line in response.text.split('\n')
                    if (entry := line.strip().lower()) and not entry.startswith('#')
                ]
                all_domains.update(domains)
                logger.info(f"Fetched {len(domains)} domains from {source_url}")

            except Exception:
                logger.exception("Failed to fetch from %s", source_url)

        if not all_domains:
            return {'status': 'no_data', 'added': 0}

        existing = set(BlockedDomain.objects.filter(is_auto_synced=True).values_list('domain', flat=True))

        new_domains = all_domains - existing

        added = 0
        if new_domains:
            objs = [
                BlockedDomain(
                    domain=domain,
                    domain_type='disposable',
                    reason='Auto-synced from public list',
                    is_active=True,
                    is_auto_synced=True,
                )
                for domain in new_domains
            ]
            before = BlockedDomain.objects.count()
            BlockedDomain.objects.bulk_create(objs, ignore_conflicts=True)
            added = BlockedDomain.objects.count() - before
            logger.info(f"Added {added} new disposable domains")

        _record_sync_time()

        return {
            'status': 'success',
            'total_sources': len(cls.SOURCES),
            'total_domains': len(all_domains),
            'added': added,
            'existing': len(existing),
        }


class BadBotSync:
    """Sync bad bot user agents from public lists."""

    DEFAULT_BAD_BOTS = _DEFAULT_BAD_BOTS

    @classmethod
    def sync(cls) -> dict:
        """
        Sync bad bot user agents.
        Returns summary of actions.
        """
        settings = SecuritySettings.get_settings()

        if not settings.sync_bad_bots:
            return {'status': 'disabled', 'added': 0}

        # Every pattern, not only synced ones: pattern is unique, and an operator's row must stay theirs.
        existing = set(BlockedUserAgent.objects.values_list('pattern', flat=True))

        added = 0
        for pattern, block_type, category, description in cls.DEFAULT_BAD_BOTS:
            if pattern not in existing:
                BlockedUserAgent.objects.create(
                    pattern=pattern,
                    block_type=block_type,
                    category=category,
                    description=description,
                    is_active=True,
                    is_auto_synced=True,
                )
                added += 1

        # Rows seeded before their AI purpose was recorded take it now, then follow the AI switches.
        for pattern, _, category, _ in cls.DEFAULT_BAD_BOTS:
            BlockedUserAgent.objects.filter(is_auto_synced=True, pattern=pattern, category='scraper').exclude(
                category=category
            ).update(category=category)
        from .crawler_feeds import apply_ai_policy

        apply_ai_policy(settings)

        if added > 0:
            logger.info(f"Added {added} new bad bot patterns")

        _record_sync_time()

        return {
            'status': 'success',
            'total_patterns': len(cls.DEFAULT_BAD_BOTS),
            'added': added,
            'existing': len(existing),
        }


def sync_all() -> dict:
    """Run all sync operations."""
    from .crawler_feeds import sync_ai_crawlers, sync_crawler_ranges
    from .feeds import sync_network_feeds

    results = {
        'disposable_domains': DisposableDomainSync.sync(),
        'bad_bots': BadBotSync.sync(),
        'ai_crawlers': sync_ai_crawlers(),
        'crawler_ranges': sync_crawler_ranges(),
        **sync_network_feeds(),
    }
    logger.info(f"Security sync completed: {results}")
    return results
