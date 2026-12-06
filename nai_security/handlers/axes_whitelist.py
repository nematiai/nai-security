"""Whitelist bypass for DynamicAxesHandler: a WhitelistedIP, or a WhitelistedUser whose
exemption covers lockout, skips axes entirely."""

import logging

from django.http import HttpRequest

# axes_integration's logger name, kept so LOGGING config keyed on it still sees these lines.
logger = logging.getLogger('nai_security.handlers.axes_integration')


class WhitelistBypassMixin:
    def _resolve_username(self, request: HttpRequest | None, credentials: dict | None) -> str | None:
        """
        Resolve the login username from credentials OR request body.
        Delegates to axes' own helper so DRF/JSON/form bodies and AXES_USERNAME_CALLABLE
        are all handled consistently with the rest of axes.
        """
        try:
            from axes.helpers import get_client_username

            return get_client_username(request, credentials)
        except Exception:
            logger.exception("Username resolution failed")
            return None

    def _lookup_user(self, username: str):
        """
        Tolerant user lookup. Tries USERNAME_FIELD first, then falls back to
        email__iexact when USERNAME_FIELD != 'email' — covers the common case
        where the login form posts an email but USERNAME_FIELD is 'username'.
        """
        try:
            from django.contrib.auth import get_user_model

            User = get_user_model()
            user = User.objects.filter(**{User.USERNAME_FIELD: username}).first()
            if user is not None:
                return user
            if User.USERNAME_FIELD != 'email':
                field_names = {f.name for f in User._meta.get_fields()}
                if 'email' in field_names:
                    return User.objects.filter(email__iexact=username).first()
            return None
        except Exception:
            logger.exception("User lookup failed for username=%s", username)
            return None

    def _is_user_active_whitelisted(self, user) -> bool:
        """
        Exempt the user from axes lockout only when their WhitelistedUser row covers
        lockout ('lockout' or 'all'). A rate_limit / ip_block / geo_block row applies
        to the SecurityMiddleware path and must NOT disable brute-force lockout.
        """
        try:
            from nai_security.models import WhitelistedUser

            return WhitelistedUser.is_whitelisted(user, check_type=WhitelistedUser.LOCKOUT)
        except Exception:
            logger.exception("Whitelist row check failed for user_id=%s", getattr(user, 'pk', None))
            return False

    def _is_request_whitelisted(self, request: HttpRequest | None, credentials: dict | None) -> bool:
        """
        Unified bypass: True if the request matches ANY whitelist source —
        WhitelistedIP for the client IP, or an active WhitelistedUser for the
        resolved login user. The IP check runs first so requests with no
        credentials (e.g., GET /login/, CSRF fetches) still bypass when the
        source IP is whitelisted.
        """
        if request is not None:
            try:
                from nai_security.models import WhitelistedIP
                from nai_security.utils import get_client_ip

                ip = get_client_ip(request)
                if ip and WhitelistedIP.is_whitelisted(ip):
                    return True
            except Exception:
                logger.exception("IP whitelist check failed")

        username = self._resolve_username(request, credentials)
        if not username:
            return False
        user = self._lookup_user(username)
        if user is None:
            return False
        return self._is_user_active_whitelisted(user)
