# Management Commands

## download_geoip

Downloads / refreshes the GeoIP country database used by country blocking, or the ASN database used by the
hosting-network rules.

```bash
python manage.py download_geoip                  # Country
python manage.py download_geoip --edition ASN    # needs MaxMind credentials
```

**With `NAI_SECURITY_MAXMIND_ACCOUNT_ID` and `NAI_SECURITY_MAXMIND_LICENSE_KEY` set** it downloads from MaxMind
and installs only when the archive matches MaxMind's published SHA-256. MaxMind's licence asks you to refresh
at least monthly. Without credentials it falls back to the mirror described below and warns that the path is
deprecated.

It writes to `--output`, else `GEOIP_PATH`; `--edition ASN` writes to `--output`, else
`NAI_SECURITY_GEOIP_ASN_PATH`. With neither set it stops with `CommandError` and installs nothing; there is no
`BASE_DIR` fallback. A directory is resolved to `GeoLite2-Country.mmdb` inside it. The download is staged beside the target
and moved into place only after the checksum matches and geoip2 can open it, so a failed run never
replaces a working database. Running web and Celery workers keep the database they opened, or keep lookups off
if it was missing, so restart them after each install.

| Flag | Setting | Effect |
| --- | --- | --- |
| `--release <tag>` | `NAI_SECURITY_GEOIP_RELEASE` | Mirror release tag to fetch. With neither set the command stops |
| `--sha256 <digest>` | `NAI_SECURITY_GEOIP_SHA256` | Expected SHA-256 of the downloaded file. The setting is used only for the release in `NAI_SECURITY_GEOIP_RELEASE` |
| `--allow-unverified` | — | Install without a checksum, trusting the mirror |
| `--output <path>` | `GEOIP_PATH` (`NAI_SECURITY_GEOIP_ASN_PATH` for ASN) | Where to write the `.mmdb` |

`--release` and `--sha256` apply to the mirror only; MaxMind downloads are checked against MaxMind's published
SHA-256. The command has no pinned release of its own: set
`NAI_SECURITY_GEOIP_RELEASE` and that release's digest in `NAI_SECURITY_GEOIP_SHA256`, and change both together. **A release with no checksum fails**: the
command raises `CommandError`, installs nothing, and prints the digest it saw so you can re-run with
`--sha256 <digest>` once you trust those bytes — or with `--allow-unverified`. Country attribution
drives country blocking and allowlist mode, so an unverified mirror is a real exposure.

```bash
python manage.py download_geoip --release 2026.10.01 --sha256 <digest>
```

**Every failure exits non-zero** — download error, checksum mismatch, unreadable file. Versions up to
1.18.0 printed a warning and exited 0 for an unverified download, so a cron job that only checks the
exit status will start reporting failures it used to swallow.

Ensure `GEOIP_PATH` points at the resulting `.mmdb` file (or the path your command writes to).

## seal_security_log

Signs new `SecurityLog` rows into the seal chain; the `security.seal_security_log` task runs the same thing.
Needs `NAI_SECURITY_LOG_MLDSA_SEED` or `NAI_SECURITY_LOG_SIGNING_KEY` (see [[Configuration]] → *Sealed security log*).

```bash
python manage.py seal_security_log                 # seal what is new
python manage.py seal_security_log --public-key    # print the ML-DSA-65 public key
```

## verify_security_log

Checks every seal: its signature, its link to the seal before it, and the rows it covers. Exits non-zero and
prints one line per problem when anything was edited, deleted, inserted or forged.

```bash
python manage.py verify_security_log
python manage.py verify_security_log --public-key <hex>      # ML-DSA only; an auditor needs no seed
python manage.py verify_security_log --expect-head <digest>  # latest SECURITY_LOG_SEALED digest, shipped off-host
python manage.py verify_security_log --retention-days 90     # seals older than this may have no rows left
```

`seal_security_log` refuses to run when seals were deleted behind the head it last wrote; verify first.

## check_endpoints

Checks from outside that private pages are closed and public ones open, with one request per page (plus its redirects).

```bash
python manage.py check_endpoints https://example.com --private /docs/ --public /health/
```

Give one or more of your own sites. `--private` and `--public` can be repeated; the lines of `private_paths` without a `*`
are checked as private too. A private page passes when Cloudflare Access, 401, 403 or 404 answers. The command exits
non-zero when a private page opens, a public one does not, or a site is down, so it can run in a pipeline or from cron.

## cloudflare_secret

Prints the header and secret that a Cloudflare Transform Rule must add before `cloudflare_only` is turned on. Treat the
output as a secret. See [[Configuration]] → *Cloudflare: private pages and origin*.

## sync_security_lists

Syncs public disposable-email domains and/or bad-bot user agents into your DB.

```bash
# everything enabled in SecuritySettings
python manage.py sync_security_lists

# domains only
python manage.py sync_security_lists --domains-only

# bots only
python manage.py sync_security_lists --bots-only
```

Requires network access (`requests`). Controlled by SecuritySettings flags:

- `sync_disposable_domains`
- `sync_bad_bots`
