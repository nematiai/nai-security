from datetime import timedelta

from django.utils import timezone

from nai_security.log_seal import verify
from nai_security.log_signing import get_verifiers
from nai_security.models import SecurityLog

KEY = 'k' * 32
SEED = '11' * 32


def _rows(n, age=timedelta(hours=1)):
    ids = [SecurityLog.log_event(ip_address='5.5.5.5', action='PATH_BLOCK', path=f'/p{i}').pk for i in range(n)]
    SecurityLog.objects.filter(pk__in=ids).update(created_at=timezone.now() - age)
    return ids


def _problems(**kwargs):
    return verify(get_verifiers(), **kwargs)[1]
