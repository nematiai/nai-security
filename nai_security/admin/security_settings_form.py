"""Refuses a save that would shut the person saving out of this page."""

from django import forms

from ..access import Unavailable, is_private, token_claims
from ..origin import HEADER, came_through_cloudflare
from ..utils import is_local_request


class SecuritySettingsForm(forms.ModelForm):
    request = None  # set by SecuritySettingsAdmin.get_form

    def clean(self):
        data = super().clean()
        if self.request is None or is_local_request(self.request):
            return data
        if data.get('cloudflare_only') and not came_through_cloudflare(self.request):
            self.add_error(
                'cloudflare_only',
                f"This request arrived without the {HEADER} header, so turning this on would lock you out. Add the "
                "Transform Rule first: manage.py cloudflare_secret prints it.",
            )
        paths = data.get('private_paths') or ''
        if is_private(paths, self.request.path, self.request.path_info) and not self._signed_in(data):
            self.add_error(
                'private_paths',
                "This page is on the list, but this request carries no valid Cloudflare Access token, so saving would "
                "lock you out. Put the path behind Access first, sign in through it, then save.",
            )
        return data

    def _signed_in(self, data) -> bool:
        team, audiences = data.get('access_team_domain') or '', data.get('access_audiences') or ''
        try:
            return token_claims(self.request, team, audiences) is not None
        except Unavailable:
            return False
