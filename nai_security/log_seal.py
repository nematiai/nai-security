"""Tamper evidence for SecurityLog: rows are chained by SHA-256 in id order from row 1, and each batch
ends in a signed seal, so editing, deleting or inserting a sealed row breaks that seal's digest."""

import hashlib
import json
import logging
from datetime import timedelta

from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import Max, Q
from django.utils import timezone

from .cache import cache
from .log_signing import get_signer
from .models import SecurityLog, SecurityLogSeal

# ponytail: fixed field list; give seals a version if SecurityLog gains a field worth sealing.
FIELDS = (
    "id", "ip_address", "country_code", "action", "severity", "path",
    "method", "user_agent", "details", "user_email", "created_at",
)  # fmt: skip
GENESIS = "0" * 64
SETTLE = timedelta(seconds=60)  # a row in a still-open transaction must not land inside a seal
BATCH = 10_000
HEAD_KEY = "sec_log_seal_head"  # outside the database, so deleting seals there cannot rewind it

logger = logging.getLogger(__name__)


class SealChainRolledBack(Exception):
    pass


def _chain(digest: str, first_id: int, last_id: int) -> tuple[str, int]:
    state, count = bytes.fromhex(digest), 0
    rows = SecurityLog.objects.filter(id__range=(first_id, last_id)).order_by("id").values_list(*FIELDS)
    for row in rows.iterator(chunk_size=int(settings.NAI_SECURITY_LOG_SEAL_CHUNK_SIZE)):
        state = hashlib.sha256(state + json.dumps(row, default=str, separators=(",", ":")).encode()).digest()
        count += 1
    return state.hex(), count


def _message(seal) -> bytes:
    return (
        f"v1:{seal.first_id}:{seal.last_id}:{seal.row_count}:{seal.previous_digest}:{seal.digest}"
        f":{seal.created_at.isoformat()}"
    ).encode()


def _cached_head() -> int:
    try:
        return cache.get(HEAD_KEY) or 0
    except Exception:
        logger.warning("Seal head unreadable from the cache; rollback check skipped", exc_info=True)
        return 0


def seal_pending(signer=None) -> int:
    signer = signer or get_signer()
    sealed = 0
    while True:
        last = SecurityLogSeal.objects.order_by("-last_id").first()
        after = last.last_id if last else 0
        if after < _cached_head():
            raise SealChainRolledBack(f"Seals end at row {after}, but rows up to {_cached_head()} were sealed")
        pending = SecurityLog.objects.filter(id__gt=after, created_at__lt=timezone.now() - SETTLE)
        ids = list(pending.order_by("id").values_list("id", flat=True)[:BATCH])
        if not ids:
            return sealed
        previous = last.digest if last else GENESIS
        seal = SecurityLogSeal(first_id=after + 1, last_id=ids[-1], previous_digest=previous, created_at=timezone.now())
        seal.digest, seal.row_count = _chain(previous, seal.first_id, seal.last_id)
        seal.algorithm, seal.signature = signer.algorithm, signer.sign(_message(seal))
        try:
            with transaction.atomic():
                seal.save()
        except IntegrityError:
            return sealed  # another worker sealed this range first
        try:
            cache.set(HEAD_KEY, seal.last_id, None)
        except Exception:
            logger.warning("Seal head not cached", exc_info=True)
        # Shipped off-host, this line lets a re-seal be caught: verify_security_log --expect-head <digest>.
        logger.info("SECURITY_LOG_SEALED rows %s-%s digest %s", seal.first_id, seal.last_id, seal.digest)
        sealed += 1


def _rows_problem(seal, expired_before) -> str:
    try:
        digest, count = _chain(seal.previous_digest, seal.first_id, seal.last_id)
    except ValueError:
        return "its previous digest is not hex; the seal was edited"
    if count == 0 and expired_before and seal.created_at < expired_before:
        return ""
    if count != seal.row_count:
        return f"sealed {seal.row_count} rows, found {count}; rows were deleted or inserted"
    return "rows were edited" if digest != seal.digest else ""


def verify(verifiers: dict, retention_days: int = 0, expect_head: str = "") -> tuple[int, list[str]]:
    expired_before = timezone.now() - timedelta(days=retention_days) if retention_days else None
    problems: list[str] = []
    previous, seals, head_seen = None, 0, not expect_head
    for seal in SecurityLogSeal.objects.order_by("first_id").iterator():
        name = f"seal {seal.pk} (rows {seal.first_id}-{seal.last_id}, {seal.created_at:%Y-%m-%d %H:%M})"
        start = (previous.last_id + 1, previous.digest) if previous else (1, GENESIS)
        if (seal.first_id, seal.previous_digest) != start:
            problems.append(f"{name}: does not follow the seal before it; a seal was deleted or replaced")
        verifier = verifiers.get(seal.algorithm)
        if verifier is None:
            problems.append(f"{name}: signed with {seal.algorithm}, and no key for it is configured")
        elif not verifier.verify(seal.signature, _message(seal)):
            problems.append(f"{name}: bad signature; the seal was forged or edited")
        if problem := _rows_problem(seal, expired_before):
            problems.append(f"{name}: {problem}")
        head_seen = head_seen or seal.digest == expect_head
        previous, seals = seal, seals + 1
    if not head_seen:
        problems.append("the pinned head digest is not in the chain; seals were rolled back or truncated")
    return seals, problems


def prunable(cutoff) -> Q:
    """Rows retention may delete: whole seals made before the cutoff, and rows past the newest seal."""
    newest = SecurityLogSeal.objects.aggregate(m=Max("last_id"))["m"]
    if newest is None:
        return Q()
    aged = SecurityLogSeal.objects.filter(created_at__lt=cutoff).aggregate(m=Max("last_id"))["m"]
    return Q(id__lte=aged or 0) | Q(id__gt=newest)
