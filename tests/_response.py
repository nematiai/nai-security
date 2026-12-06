import contextlib
from datetime import timedelta
from unittest import mock

from django.contrib.auth import get_user_model
from django.contrib.auth.base_user import AbstractBaseUser
from django.core.cache import cache
from django.core.exceptions import FieldDoesNotExist
from django.utils import timezone

from nai_security.models import BlockedDomain, SecurityLog, SecuritySettings

IP = '203.0.113.5'
ALERT = 'nai_security.response.actions.send_alert'
EXPIRY_ALERT = 'nai_security.response.expiry.send_alert'


def never_verified(user):
    return False


def configure(**fields):
    return SecuritySettings.objects.update_or_create(pk=1, defaults=fields)[0]


def reset(**fields):
    cache.clear()
    configure(auto_response_enabled=True, notification_email='ops@example.org', **fields)


def make_user(name='mallory', domain='spam.io', joined_hours_ago=0, **extra):
    user = get_user_model().objects.create_user(name, f'{name}@{domain}', 'pw', **extra)
    if joined_hours_ago:
        get_user_model().objects.filter(pk=user.pk).update(
            date_joined=timezone.now() - timedelta(hours=joined_hours_ago)
        )
        user.refresh_from_db()
    return user


def risky(user, domain='spam.io'):
    """80 points: the domain was blocked after signup (50) and tripped a velocity limit at signup (30)."""
    BlockedDomain.objects.get_or_create(domain=domain, defaults={'domain_type': 'spam'})
    SecurityLog.log_event(
        ip_address=IP,
        action='SIGNUP_VELOCITY',
        path='signup',
        details=f"domain signup limit 5/60 min reached: 6 signups (3 created, 4 IPs) domain={domain}",
    )
    return user


@contextlib.contextmanager
def without_user_fields(*names):
    """The user model as an AbstractBaseUser model without these fields: no query field, and no attribute
    unless AbstractBaseUser defines one (is_active = True)."""
    model = get_user_model()
    opts, real_get_field = model._meta, model._meta.get_field
    kept = [field for field in opts.get_fields() if field.name not in names]

    def get_field(name):
        if name in names:
            raise FieldDoesNotExist(name)
        return real_get_field(name)

    def absent(self):
        raise AttributeError

    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(opts, 'get_field', get_field))
        stack.enter_context(mock.patch.object(opts, 'get_fields', lambda **kwargs: kept))
        for name in names:
            stand_in = getattr(AbstractBaseUser, name, property(absent, lambda self, value: None))
            stack.enter_context(mock.patch.object(model, name, stand_in))
        yield
