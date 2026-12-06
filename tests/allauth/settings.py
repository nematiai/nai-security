"""tests.settings plus django-allauth. Run: pytest --ds=tests.allauth.settings tests/allauth"""

from tests.settings import *

INSTALLED_APPS = [*INSTALLED_APPS, 'allauth', 'allauth.account', 'allauth.socialaccount', 'allauth.headless']
MIDDLEWARE = [*MIDDLEWARE, 'allauth.account.middleware.AccountMiddleware']
AUTHENTICATION_BACKENDS = [*AUTHENTICATION_BACKENDS, 'allauth.account.auth_backends.AuthenticationBackend']
ROOT_URLCONF = 'tests.allauth.urls'

ACCOUNT_SIGNUP_FORM_CLASS = 'tests.allauth.readme_forms.SignupChecks'
ACCOUNT_LOGIN_METHODS = {'email'}
ACCOUNT_SIGNUP_FIELDS = ['email*', 'password1*']
ACCOUNT_EMAIL_VERIFICATION = 'none'
NAI_SECURITY_CAPTCHA_PROVIDER = 'tests.allauth.captcha.GoodTokenOnly'
