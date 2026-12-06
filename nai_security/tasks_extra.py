import logging

from ._celery import shared_task

logger = logging.getLogger(__name__)


@shared_task(name='security.send_security_alert')
def send_security_alert(subject, message):
    """Deliver one alert by email and Telegram. Queued by nai_security.alerts.send_alert."""
    from .alerts import deliver

    return {'sent': deliver(subject, message)}


@shared_task(name='security.push_edge_blocks')
def push_edge_blocks():
    """Mirror IP blocks to Cloudflare. Run every 5 minutes when push_blocks_to_edge is on."""
    from .edge import push_edge_blocks as push

    try:
        return push()
    except Exception as e:
        logger.exception("Edge push failed")
        return {'error': str(e)}


@shared_task(name='security.remove_edge_rule')
def remove_edge_rule(rule_id):
    """Delete one Cloudflare rule of a deleted block. Queued by nai_security.edge.forget_rule."""
    from .edge import delete_rule

    return {'removed': delete_rule(rule_id)}


@shared_task(name='security.flush_block_counts')
def flush_block_counts():
    """Persist buffered BlockedUserAgent / RateLimitRule block counts. Run every 15 minutes."""
    from .block_counts import flush_block_counts as flush

    return {'flushed': flush()}
