# Installation

## Install from PyPI

```bash
pip install nai-security
```

With optional integrations:

```bash
pip install "nai-security[all]"
```

Individual extras:

```bash
pip install "nai-security[axes]"
pip install "nai-security[import-export]"
pip install "nai-security[unfold]"
pip install "nai-security[celery]"
pip install "nai-security[redis]"
pip install "nai-security[pq]"
pip install "nai-security[dns]"
pip install "nai-security[psl]"
```

`[all]` is axes + import-export + unfold + redis. Celery, `pq` (ML-DSA log seals, `cryptography>=50`), `dns`
(MX check on signup domains, `dnspython>=2.9.2`) and `psl` (signup limits per registrable domain, `publicsuffixlist`)
are separate.

For local tests and audit tools ([uv](https://docs.astral.sh/uv/), pinned by `uv.lock`):

```bash
uv sync --all-extras
make test
```

## 1. Add the app

```python
INSTALLED_APPS = [
    # Add the app for each extra you installed and want active.
    # "unfold",         # [unfold]        — themed admin
    # "import_export",  # [import-export] — bulk import/export on block lists
    # "axes",           # [axes]          — login lockout
    "nai_security",
]
```

Installing an extra and **not** listing its app is safe — that feature is simply inactive. Listing an
app whose package is not installed is not: Django fails at startup.

## 2. Add middleware (order matters)

`SecurityMiddleware` **must** come **after** `AuthenticationMiddleware`. The package raises `ImproperlyConfigured` at startup if order is wrong.

```python
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "nai_security.middleware.SecurityMiddleware",
    "nai_security.middleware.RateLimitLoggingMiddleware",  # optional
]
```

## 3. Configure every setting (required)

nai-security has no defaults. All 64 settings — every `NAI_SECURITY_*` key plus `GEOIP_PATH` — must be set, or
Django refuses to start with `ImproperlyConfigured: nai-security settings: missing <KEY>, ...`, naming every
missing key.

1. Copy the `.env` block from the README (*Configuration (required)*) into your `.env`. Every key is there with
   its recommended value. Keep secrets empty until you use the feature; production `.env` is placed on the server
   by hand.
2. Load it in `settings.py`:

```python
from nai_security.conf import from_environ

globals().update(from_environ())
```

`from_environ()` reads `os.environ` (filled from `.env`, for example by docker compose `env_file`) and has no
fallback. You may set the settings from your own config loader instead, as long as every key is set. Each key's
format and meaning: [[Configuration]].

`GEOIP_PATH` may be the `.mmdb` file or a directory; a directory is resolved to `GeoLite2-Country.mmdb` inside it.
Empty turns country lookups off.

Download DB:

```bash
python manage.py download_geoip
```

## 4. Migrate

```bash
python manage.py migrate nai_security
# or
python manage.py migrate
```

## 5. Cache / Redis

The package caches settings, block lookups and whitelist results through Django’s cache framework
(`django.core.cache`). **Configure a shared backend in production** — Redis, Memcached, or the
database:

```python
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": "redis://127.0.0.1:6379/1",
    }
}
```

On Django’s default `LocMemCache` the cache is **per process**, and this breaks:

- A toggle saved in the admin, or a new `BlockedIP`, invalidates only the worker that handled the
  save. Every other worker keeps serving its stale value for up to `NAI_SECURITY_SETTINGS_CACHE_SECONDS` /
  `NAI_SECURITY_RULE_CACHE_SECONDS` (300 recommended) — `NAI_SECURITY_BLOCK_MISS_CACHE_SECONDS` (30
  recommended) for an IP that was not blocked the last time that worker looked it up.
- Signup velocity limits and the alert cap count in the cache too, so each worker counts alone.
- `LocMemCache` culls at `MAX_ENTRIES = 300`. The middleware writes up to three keys per distinct
  client IP, so roughly 100 addresses is enough to evict the `SecuritySettings` singleton with them.

Django's Redis backend needs the `redis` client: install `nai-security[redis]` (or `[all]`). Memcached and database caches need nothing extra.

## Verify

1. Start your project
2. Open admin → Security models appear
3. Hit a blocked IP/country and confirm a `SecurityLog` row is created

Next: [[Configuration]] · [[Admin-Guide]]
