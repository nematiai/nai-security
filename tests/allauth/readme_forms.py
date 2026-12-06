# myapp/forms.py, with ACCOUNT_SIGNUP_FORM_CLASS = "myapp.forms.SignupChecks" in settings.py
from allauth.core import context
from django import forms

from nai_security.models import BlockedDomain, BlockedEmail
from nai_security.signup import (
    VelocityDecision,
    captcha_required,
    check_signup_velocity,
    record_signup_attempt,
    verify_captcha,
)
from nai_security.utils import get_client_ip

TOKEN_FIELD = "cf-turnstile-response"  # the Turnstile widget's field; headless clients send it in the JSON body


class SignupChecks(forms.Form):
    """allauth makes every signup form inherit this class, and no other form."""

    def clean(self):
        cleaned_data = super().clean()
        if self.errors:  # an invalid form must not spend the single-use CAPTCHA token
            return cleaned_data
        email = cleaned_data.get("email") or ""
        ip = get_client_ip(context.request)
        decision = check_signup_velocity(email, ip)
        refused = decision == VelocityDecision.BLOCK or BlockedEmail.is_email_blocked(email)
        refused = refused or BlockedDomain.is_domain_blocked(email)
        if not refused and captcha_required(decision):
            refused = not verify_captcha(str(self.data.get(TOKEN_FIELD, "")), ip).success
        if refused:
            record_signup_attempt(email, ip, success=False)
            raise forms.ValidationError("We could not create an account with this email address.")
        return cleaned_data

    def signup(self, request, user):
        record_signup_attempt(self.cleaned_data.get("email") or "", get_client_ip(request), success=True)
