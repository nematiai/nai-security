import logging


def passthrough_task(*args, **kwargs):
    """Stands in for celery.shared_task when Celery is not installed."""

    def decorator(func):
        return func

    return decorator(args[0]) if args and callable(args[0]) else decorator


try:
    from celery import shared_task
except ImportError:
    shared_task = passthrough_task

logger = logging.getLogger(__name__)


@shared_task(name='security.process_auto_blocks')
def process_auto_blocks():
    """
    Process recent security events and auto-block abusive IPs/countries.
    Run every 5-10 minutes.
    """
    from .services import AutoBlocker

    try:
        result = AutoBlocker.process_recent_events()
        logger.info(f"Auto-block processing: {result}")
        return result
    except Exception as e:
        logger.exception("Auto-block processing failed")
        return {'error': str(e)}


@shared_task(name='security.cleanup_expired_blocks')
def cleanup_expired_blocks():
    """
    Clean up expired IP blocks.
    Run hourly.
    """
    from .services import AutoBlocker

    try:
        count = AutoBlocker.cleanup_expired_blocks()
        return {'cleaned': count}
    except Exception as e:
        logger.exception("Cleanup failed")
        return {'error': str(e)}


@shared_task(name='security.cleanup_security_logs')
def cleanup_security_logs(batch_size=5000):
    """Delete security logs past the retention window.
    Run daily.
    """
    from datetime import timedelta

    from django.utils import timezone

    from .log_seal import prunable
    from .models import SecurityLog, SecuritySettings

    try:
        days = SecuritySettings.get_settings().log_retention_days
        if not days:
            return {'deleted': 0, 'retention_days': 0}

        cutoff = timezone.now() - timedelta(days=days)
        expired = SecurityLog.objects.filter(prunable(cutoff), created_at__lt=cutoff)
        deleted = 0
        while True:
            # Bounded batches: at the rates this table is written (millions of rows a
            # day under attack) one unbudgeted DELETE holds locks for the whole scan.
            ids = list(expired.values_list('pk', flat=True)[:batch_size])
            if not ids:
                break
            deleted += SecurityLog.objects.filter(pk__in=ids).delete()[0]
            if len(ids) < batch_size:
                break
        return {'deleted': deleted, 'retention_days': days}
    except Exception as e:
        logger.exception("Security log cleanup failed")
        return {'error': str(e)}


@shared_task(name='security.seal_security_log')
def seal_security_log():
    """Sign new security log rows into the seal chain. Run every 5-15 minutes."""
    from .log_seal import seal_pending

    try:
        return {'sealed': seal_pending()}
    except Exception as e:
        logger.exception("Security log sealing failed")
        return {'error': str(e)}


@shared_task(name='security.sync_security_lists')
def sync_security_lists():
    """
    Sync disposable email domains and bad bot lists.
    Run weekly.
    """
    from .services.sync_services import sync_all

    try:
        result = sync_all()
        return result
    except Exception as e:
        logger.exception("Security sync failed")
        return {'error': str(e)}


@shared_task(name='security.generate_security_report')
def generate_security_report():
    """
    Generate daily security report.
    Run daily.
    """
    from datetime import timedelta

    from django.db.models import Count
    from django.utils import timezone

    from .models import BlockedIP, LoginHistory, SecurityLog

    try:
        yesterday = timezone.now() - timedelta(days=1)

        # Get stats
        total_blocks = SecurityLog.objects.filter(created_at__gte=yesterday).count()

        blocks_by_action = dict(
            SecurityLog.objects.filter(created_at__gte=yesterday).values_list('action').annotate(count=Count('id'))
        )

        top_blocked_ips = list(
            SecurityLog.objects.filter(created_at__gte=yesterday)
            .values('ip_address')
            .annotate(count=Count('id'))
            .order_by('-count')[:10]
        )

        top_blocked_countries = list(
            SecurityLog.objects.filter(created_at__gte=yesterday)
            .exclude(country_code='')
            .values('country_code')
            .annotate(count=Count('id'))
            .order_by('-count')[:10]
        )

        new_auto_blocks = BlockedIP.objects.filter(is_auto_blocked=True, created_at__gte=yesterday).count()

        suspicious_logins = LoginHistory.objects.filter(is_suspicious=True, created_at__gte=yesterday).count()

        top_alerts = list(
            SecurityLog.objects.filter(
                created_at__gte=yesterday,
                action__in=('SIGNATURE_MATCH', 'PASSIVE_ALERT'),
            )
            .values('action', 'details', 'severity')
            .annotate(count=Count('id'))
            .order_by('-count')[:20]
        )

        report = {
            'period': 'last_24h',
            'total_blocks': total_blocks,
            'blocks_by_action': blocks_by_action,
            'top_blocked_ips': top_blocked_ips,
            'top_blocked_countries': top_blocked_countries,
            'new_auto_blocks': new_auto_blocks,
            'suspicious_logins': suspicious_logins,
            'top_alerts': top_alerts,
        }

        logger.info(f"Security report: {report}")

        return report

    except Exception as e:
        logger.exception("Report generation failed")
        return {'error': str(e)}
