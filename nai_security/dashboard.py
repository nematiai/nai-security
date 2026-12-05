"""Security numbers, computed once for the daily report, the admin dashboard and unfold's index."""

from datetime import timedelta

from django.db.models import Count
from django.db.models.functions import TruncDate
from django.utils import timezone

DASHBOARD_DAYS = 14


def security_stats(since) -> dict:
    from .models import BlockedIP, LoginHistory, SecurityLog

    logs = SecurityLog.objects.filter(created_at__gte=since)
    return {
        'total_blocks': logs.count(),
        'blocks_by_action': dict(logs.values_list('action').annotate(count=Count('id'))),
        'top_blocked_ips': list(logs.values('ip_address').annotate(count=Count('id')).order_by('-count')[:10]),
        'top_blocked_countries': list(
            logs.exclude(country_code='').values('country_code').annotate(count=Count('id')).order_by('-count')[:10]
        ),
        'new_auto_blocks': BlockedIP.objects.filter(is_auto_blocked=True, created_at__gte=since).count(),
        'suspicious_logins': LoginHistory.objects.filter(is_suspicious=True, created_at__gte=since).count(),
        'top_alerts': list(
            logs.filter(action__in=('SIGNATURE_MATCH', 'PASSIVE_ALERT'))
            .values('action', 'details', 'severity')
            .annotate(count=Count('id'))
            .order_by('-count')[:20]
        ),
    }


def dashboard_context() -> dict:
    from .models import BlockedIP, BlockedNetwork, SecurityLog, SecurityLogSeal

    now = timezone.now()
    daily = list(
        SecurityLog.objects.filter(created_at__gte=now - timedelta(days=DASHBOARD_DAYS))
        .annotate(day=TruncDate('created_at'))
        .values('day')
        .annotate(count=Count('id'))
        .order_by('day')
    )
    peak = max((d['count'] for d in daily), default=0) or 1
    for day in daily:
        day['percent'] = round(100 * day['count'] / peak)
    return {
        'last_24h': security_stats(now - timedelta(days=1)),
        'daily': daily,
        'active_ip_blocks': BlockedIP.objects.filter(is_active=True).count(),
        'active_networks': dict(
            BlockedNetwork.objects.filter(is_active=True).values_list('source').annotate(count=Count('id'))
        ),
        'last_seal': SecurityLogSeal.objects.order_by('-pk').first(),
    }


def dashboard_callback(request, context):
    """UNFOLD = {"DASHBOARD_CALLBACK": "nai_security.dashboard.dashboard_callback"}."""
    context['nai_security'] = dashboard_context()
    return context
