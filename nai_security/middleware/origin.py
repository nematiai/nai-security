"""What SecurityMiddleware checks before anything else, whitelists included: the request came through Cloudflare, and
a private path carries a Cloudflare Access token."""

from django.http import HttpResponse, HttpResponseForbidden

from ..access import Unavailable, is_private, token_claims
from ..origin import came_through_cloudflare
from .checks import typed


def origin_refusal(request, settings, log):
    """A refusal, or None to go on. Neither setting on costs nothing."""
    if settings.cloudflare_only and not came_through_cloudflare(request):
        log('ORIGIN_BYPASS')
        return HttpResponseForbidden("Access denied")
    if not settings.private_paths or not is_private(settings.private_paths, request.path, request.path_info):
        return None
    try:
        claims = token_claims(request, settings.access_team_domain, settings.access_audiences)
    except Unavailable:
        # Closed, but not the visitor's fault: nothing is logged that could get a colleague's IP blocked.
        return HttpResponse("Service unavailable", status=503)
    if claims is None:
        log('PRIVATE_PATH' if typed(request) else 'PRIVATE_PATH_CROSS_SITE')
        return HttpResponseForbidden("Access denied")
    return None
