"""Request-pattern signatures for the common injection classes.

Detection only — a match never rewrites the request. Default mode is log-only
(SecuritySettings.signature_blocking_enabled) because a signature set tuned on
someone else's traffic false-positives on yours.
"""

import re
from urllib.parse import unquote_plus

from django.conf import settings

FORM_CONTENT_TYPES = (
    'application/x-www-form-urlencoded',
    'multipart/form-data',
)

SIGNATURES = (
    ('SQLI_UNION', re.compile(r"\bunion\b[\s(]*\bselect\b", re.IGNORECASE)),
    ('SQLI_BOOLEAN', re.compile(r"['\")]\s*(or|and)\s+['\"]?[\w.]+['\"]?\s*=\s*['\"]?[\w.]+", re.IGNORECASE)),
    ('SQLI_STACKED', re.compile(r";\s*(drop|insert|update|delete|truncate|alter)\s+\w", re.IGNORECASE)),
    (
        'SQLI_TIME',
        re.compile(r"\b(sleep|pg_sleep|benchmark|dbms_pipe\.receive_message)\s*\(|\bwaitfor\s+delay\b", re.IGNORECASE),
    ),
    ('SQLI_ERROR', re.compile(r"\b(extractvalue|updatexml|xmltype|utl_inaddr)\s*\(", re.IGNORECASE)),
    ('SQLI_INLINE_COMMENT', re.compile(r"/\*!\d*\s*\w", re.IGNORECASE)),
    (
        'NOSQL_OPERATOR',
        re.compile(r"[\[{\"']\s*\$(ne|gt|gte|lt|lte|regex|where|in|nin|expr)\s*[\"'\]}:]", re.IGNORECASE),
    ),
    ('GRAPHQL_INTROSPECTION', re.compile(r"\b__schema\b\s*[({]|\b__type\s*\(", re.IGNORECASE)),
    ('LDAP_INJECTION', re.compile(r"\)\s*\(\s*[|&]\s*\(|\*\)\s*\(\s*(uid|cn|objectclass)\s*=", re.IGNORECASE)),
    (
        'XPATH_INJECTION',
        re.compile(r"\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+\s*\bor\b\s+['\"]|count\s*\(\s*/\*", re.IGNORECASE),
    ),
    (
        'SSTI_TEMPLATE',
        re.compile(r"\{\{.*?(__class__|__globals__|self\.|config\.).*?\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}", re.DOTALL),
    ),
    ('XXE_ENTITY', re.compile(r"<!ENTITY\s+\S+\s+SYSTEM\b|<!DOCTYPE[^>]+\[\s*<!ENTITY", re.IGNORECASE)),
    ('HQL_INJECTION', re.compile(r"\bfrom\s+\w+\s+where\b.*?\b(\d+\s*=\s*\d+|like\s*'%')", re.IGNORECASE)),
)

_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_WHITESPACE = re.compile(r"\s+")


def _variants(value: str):
    """The raw value, its percent-decodings, and a comment-stripped form.

    sqlmap's tamper scripts hide a payload behind encoding or an inline comment,
    so matching only the literal query string misses every obfuscated one.
    """
    raw = value[: int(settings.NAI_SECURITY_SIGNATURE_MAX_BYTES)]
    seen = set()
    current = raw
    for _ in range(3):
        if current in seen:
            break
        seen.add(current)
        yield current
        deobfuscated = _WHITESPACE.sub(' ', _COMMENT.sub(' ', current))
        if deobfuscated not in seen:
            seen.add(deobfuscated)
            yield deobfuscated
        decoded = unquote_plus(current)
        if decoded == current:
            break
        current = decoded


def match_signature(value: str) -> str | None:
    """Rule id of the first signature this value matches, or None."""
    if not value:
        return None
    for variant in _variants(value):
        for rule_id, pattern in SIGNATURES:
            if pattern.search(variant):
                return rule_id
    return None


def scan_request(request) -> str | None:
    """Rule id of the first signature matched on any inspected surface, or None.

    Surfaces: query string, form body, cookies, User-Agent, Referer. A non-form
    body is not read — doing so would consume an upload stream on every request.
    """
    # ponytail: form bodies only; raw JSON/XML bodies need a buffered read, add
    # that behind its own setting if a JSON API surface needs covering.
    values = [request.META.get('QUERY_STRING', '')]

    if request.content_type in FORM_CONTENT_TYPES:
        for key, value in request.POST.items():
            values.append(key)
            values.append(value)

    values.extend(request.COOKIES.values())
    values.append(request.META.get('HTTP_USER_AGENT', ''))
    values.append(request.META.get('HTTP_REFERER', ''))

    for value in values:
        rule_id = match_signature(value)
        if rule_id:
            return rule_id
    return None
