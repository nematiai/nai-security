"""Mirror IP blocks to Cloudflare IP Access Rules, so a flood is dropped at the edge before Django.
Runs from a task, never in the request path. Deactivate a block (or let it expire) to lift its
edge rule on the next run; deleting the row (bulk deletes too) removes it once the delete commits."""

import ipaddress
import logging
from typing import Any

import requests
from django.conf import settings
from django.db import transaction
from django.db.models import Q

from .utils import unexpired

logger = logging.getLogger(__name__)

API = 'https://api.cloudflare.com/client/v4/{scope}/{scope_id}/firewall/access_rules/rules'
EDGE_PREFIXES = {4: (16, 24, 32), 6: (32, 48, 64, 128)}


def _timeout() -> float:
    return float(settings.NAI_SECURITY_CLOUDFLARE_TIMEOUT)


def _endpoint() -> str | None:
    zone, account = settings.NAI_SECURITY_CLOUDFLARE_ZONE_ID, settings.NAI_SECURITY_CLOUDFLARE_ACCOUNT_ID
    if not settings.NAI_SECURITY_CLOUDFLARE_API_TOKEN or not (zone or account):
        return None
    return API.format(scope='zones' if zone else 'accounts', scope_id=zone or account)


def _headers() -> dict:
    return {'Authorization': f"Bearer {settings.NAI_SECURITY_CLOUDFLARE_API_TOKEN}"}


def configuration(value: str) -> dict | None:
    """Cloudflare's target for an address or range; None for a prefix it cannot hold."""
    net = ipaddress.ip_network(value, strict=False)
    if net.prefixlen not in EDGE_PREFIXES[net.version]:
        return None
    if net.prefixlen == net.max_prefixlen:
        return {'target': 'ip' if net.version == 4 else 'ip6', 'value': str(net.network_address)}
    return {'target': 'ip_range', 'value': str(net)}


def delete_rule(rule_id: str) -> bool:
    endpoint = _endpoint()
    if not endpoint or not rule_id:
        return False
    try:
        response = requests.delete(f"{endpoint}/{rule_id}", headers=_headers(), timeout=_timeout())
        return response.ok or response.status_code == 404
    except requests.RequestException as exc:
        logger.error("Cloudflare rule %s not deleted, remove it by hand: %s", rule_id, type(exc).__name__)
        return False


def forget_rule(rule_id: str) -> None:
    """Remove a deleted block's edge rule once the delete commits, through Celery when it runs."""
    if not rule_id or not _endpoint():
        return

    def remove():
        from .tasks import remove_edge_rule

        queue = getattr(remove_edge_rule, 'delay', None)
        try:
            (queue or remove_edge_rule)(rule_id)
        except Exception:  # noqa: BLE001 — a broker outage must not leave the rule behind
            delete_rule(rule_id)

    transaction.on_commit(remove)


def _create(endpoint: str, value: str, reason: str, mode: str) -> str | None:
    config = configuration(value)
    if config is None:
        return None
    body: dict[str, Any] = {'mode': mode, 'configuration': config, 'notes': f"nai-security: {reason}"[:500]}
    try:
        response = requests.post(endpoint, json=body, headers=_headers(), timeout=_timeout())
        response.raise_for_status()
        return response.json()['result']['id']
    except (requests.RequestException, KeyError, TypeError, ValueError) as exc:
        logger.error("Cloudflare rule for %s not created: %s", value, type(exc).__name__)
        return None


def push_edge_blocks() -> dict:
    from .challenge import configured
    from .models import BlockedIP, BlockedNetwork, SecuritySettings

    endpoint = _endpoint()
    security = SecuritySettings.get_settings()
    if not security.push_blocks_to_edge or not endpoint:
        return {'status': 'disabled'}
    live = Q(is_active=True) & unexpired()
    batch = int(settings.NAI_SECURITY_EDGE_BATCH)
    created = removed = 0
    # A visitor the app would challenge must be able to reach the challenge.
    auto_mode = 'managed_challenge' if security.challenge_auto_blocks and configured() else 'block'
    for model, field, scope in (
        (BlockedIP, 'ip_address', Q()),
        (BlockedNetwork, 'cidr', Q(source__in=('manual', 'auto'))),
    ):
        for row in model.objects.filter(live & scope, edge_rule_id='')[:batch]:
            mode = auto_mode if row.is_auto_blocked else 'block'
            rule_id = _create(endpoint, getattr(row, field), row.reason or 'blocked', mode)
            if rule_id:
                model.objects.filter(pk=row.pk).update(edge_rule_id=rule_id)
                created += 1
        for row in model.objects.filter(~live).exclude(edge_rule_id='')[:batch]:
            if delete_rule(row.edge_rule_id):
                model.objects.filter(pk=row.pk).update(edge_rule_id='')
                removed += 1
    return {'status': 'success', 'created': created, 'removed': removed}
