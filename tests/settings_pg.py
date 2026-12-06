"""PostgreSQL run for the select_for_update tests: DJANGO_SETTINGS_MODULE=tests.settings_pg. Not used by
the default run; every connection parameter must be set in the environment."""

import os

from tests.settings import *

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': os.environ['NAI_SECURITY_TEST_PG_NAME'],
        'USER': os.environ['NAI_SECURITY_TEST_PG_USER'],
        'PASSWORD': os.environ['NAI_SECURITY_TEST_PG_PASSWORD'],
        'HOST': os.environ['NAI_SECURITY_TEST_PG_HOST'],
        'PORT': os.environ['NAI_SECURITY_TEST_PG_PORT'],
    }
}
