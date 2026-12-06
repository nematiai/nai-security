import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SECRET_KEY = 'test-secret-key-not-for-production'
DEBUG = True
ALLOWED_HOSTS = ['*']

INSTALLED_APPS = [
    'unfold',
    'django.contrib.contenttypes',
    'django.contrib.auth',
    'django.contrib.admin',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'import_export',
    'axes',
    'nai_security',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'nai_security.middleware.SecurityMiddleware',
    'nai_security.middleware.RateLimitLoggingMiddleware',
]

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': ':memory:',
    }
}

ROOT_URLCONF = 'tests.urls'
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'
USE_TZ = True
STATIC_URL = '/static/'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ]
        },
    }
]

AXES_ENABLED = True
AXES_FAILURE_LIMIT = 5
AXES_HANDLER = 'nai_security.handlers.axes_integration.DynamicAxesHandler'
AXES_COOLOFF_TIME = None
AUTHENTICATION_BACKENDS = [
    'axes.backends.AxesStandaloneBackend',
    'django.contrib.auth.backends.ModelBackend',
]

# Every nai-security setting is required: these are the values the package used to default to.
GEOIP_PATH = ''
NAI_SECURITY_TRUST_PROXY_HEADERS = 0
NAI_SECURITY_APPROVED_PROXIES = ['127.0.0.0/8', '::1/128', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7']
NAI_SECURITY_IPV6_PREFIX = 64
NAI_SECURITY_EXEMPT_PATHS = ['/health/', '/health', '/ready/', '/ready', '/favicon.ico']
NAI_SECURITY_SETTINGS_CACHE_SECONDS = 300
NAI_SECURITY_RULE_CACHE_SECONDS = 300
NAI_SECURITY_BLOCK_MISS_CACHE_SECONDS = 30
NAI_SECURITY_WHITELIST_CACHE_SECONDS = 300
NAI_SECURITY_GEOIP_CACHE_SECONDS = 3600
NAI_SECURITY_NETWORK_INDEX_MAX_AGE = 300
NAI_SECURITY_SIGNATURE_MAX_BYTES = 4096
NAI_SECURITY_PASSIVE_MAX_BYTES = 65536
NAI_SECURITY_UA_REGEX_MAX_LENGTH = 512
NAI_SECURITY_HONEYPOT_FIELD = 'nai_hp'
NAI_SECURITY_STRIP_HEADERS = ['Server', 'X-Powered-By', 'X-AspNet-Version', 'X-AspNetMvc-Version', 'X-Runtime',
                              'X-Generator', 'X-Drupal-Cache', 'X-Varnish']  # fmt: skip
NAI_SECURITY_BLOCK_COUNT_FLUSH_THRESHOLD = 100
NAI_SECURITY_BLOCK_COUNT_TTL = 7 * 86400
NAI_SECURITY_BLOCK_COUNT_FLUSH_SECONDS = 300
NAI_SECURITY_BLOCK_COUNT_LOCK_SECONDS = 30
NAI_SECURITY_GEOIP_ASN_PATH = ''
NAI_SECURITY_HOSTING_ASNS = [16509, 14618, 396982, 8075, 14061, 16276, 24940, 213230, 63949, 20473, 45102, 132203,
                             31898, 51167, 12876, 60781, 28753, 9009, 212238, 36352]  # fmt: skip
NAI_SECURITY_MAXMIND_ACCOUNT_ID = ''
NAI_SECURITY_MAXMIND_LICENSE_KEY = ''
NAI_SECURITY_GEOIP_DOWNLOAD_TIMEOUT = 120
NAI_SECURITY_GEOIP_RELEASE = '2026.09.01'
NAI_SECURITY_GEOIP_SHA256 = '7e5e06e029f44384ea9a6f086b20b6a09614922b9161de69b90a2598cf14225b'
NAI_SECURITY_FEED_TIMEOUT = 30
NAI_SECURITY_FEED_REFETCH_SECONDS = 3600
NAI_SECURITY_CLOUDFLARE_API_TOKEN = ''
NAI_SECURITY_CLOUDFLARE_ZONE_ID = ''
NAI_SECURITY_CLOUDFLARE_ACCOUNT_ID = ''
NAI_SECURITY_CLOUDFLARE_TIMEOUT = 15
NAI_SECURITY_EDGE_BATCH = 200
NAI_SECURITY_TURNSTILE_SITE_KEY = ''
NAI_SECURITY_TURNSTILE_SECRET_KEY = ''
NAI_SECURITY_CHALLENGE_PASS_MINUTES = 60
NAI_SECURITY_CAPTCHA_PROVIDER = 'turnstile'
NAI_SECURITY_CAPTCHA_TIMEOUT = 10
NAI_SECURITY_CAPTCHA_RETRIES = 1
NAI_SECURITY_CAPTCHA_HOSTNAMES: list[str] = []
NAI_SECURITY_MX_TIMEOUT = 2
NAI_SECURITY_MX_CACHE_SECONDS = 86400
NAI_SECURITY_PWNED_TIMEOUT = 3
NAI_SECURITY_RISK_SIGNALS = [
    f'nai_security.response.scoring.{name}'
    for name in ('blocked_domain', 'undeliverable_domain', 'signup_burst', 'many_countries', 'suspicious_logins',
                 'captcha_failures')
]  # fmt: skip
NAI_SECURITY_RISK_POINTS = {'blocked_domain': 50, 'undeliverable_domain': 30, 'verified_undeliverable': 40,
                            'signup_burst': 30, 'many_countries': 30, 'suspicious_login': 15,
                            'suspicious_login_cap': 45, 'captcha_failures': 20}  # fmt: skip
NAI_SECURITY_RISK_CAPTCHA_WINDOW_MINUTES = 60
NAI_SECURITY_RISK_REALERT_HOURS = 24
NAI_SECURITY_SWEEP_BATCH = 1000
NAI_SECURITY_EXPIRY_BATCH = 500
NAI_SECURITY_EMAIL_VERIFIED_CHECK = ''
NAI_SECURITY_PROTECTED_ACCOUNT_CHECK = ''
NAI_SECURITY_ALERTS_PER_HOUR = 30
NAI_SECURITY_TELEGRAM_BOT_TOKEN = ''
NAI_SECURITY_TELEGRAM_CHAT_ID = ''
NAI_SECURITY_TELEGRAM_TIMEOUT = 10
NAI_SECURITY_LOG_CLEANUP_BATCH = 5000
NAI_SECURITY_LOG_SEAL_CHUNK_SIZE = 2000
NAI_SECURITY_LOG_SIGNING_KEY = ''
NAI_SECURITY_LOG_MLDSA_SEED = ''
NAI_SECURITY_CSP_REPORT_MAX_BYTES = 64 * 1024
NAI_SECURITY_CSP_REPORTS_PER_POST = 20
NAI_SECURITY_CSP_REPORTS_PER_HOUR = 100
NAI_SECURITY_SECURITY_TXT: dict = {}
