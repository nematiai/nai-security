"""Signup protection the host project calls from its signup flow."""

from .captcha import CaptchaResult, captcha_required, verify_captcha
from .domains import is_undeliverable_domain
from .velocity import VelocityDecision, check_signup_velocity, record_signup_attempt

__all__ = [
    'CaptchaResult',
    'VelocityDecision',
    'captcha_required',
    'check_signup_velocity',
    'is_undeliverable_domain',
    'record_signup_attempt',
    'verify_captcha',
]
