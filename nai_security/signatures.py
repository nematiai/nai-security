"""Request-pattern signatures for the common injection classes.

Detection only — a match never rewrites the request. Default mode is log-only
(SecuritySettings.signature_blocking_enabled) because a signature set tuned on
someone else's traffic false-positives on yours.
"""

import html
import json
import re
from bisect import bisect_left
from urllib.parse import unquote_plus

from django.conf import settings
from django.core.exceptions import RequestDataTooBig
from django.http import UnreadablePostError
from django.http.request import RawPostDataException

FORM_CONTENT_TYPES = (
    'application/x-www-form-urlencoded',
    'multipart/form-data',
)
# Bodies never read: no application stores a query or a template from them.
BINARY_CONTENT_TYPES = ('application/octet-stream', 'application/pdf', 'application/zip', 'application/gzip')
BINARY_PREFIXES = ('image/', 'audio/', 'video/', 'font/')

# Joins every value of a request into one text. No signature can match across it, so a payload is
# found inside one value and two harmless values never add up to a match.
SEP = '\x00'
# How far apart the parts of a two-part signature may sit.
REACH = 256


class _Near:
    """`anchor` with the text `before` at most REACH characters ahead and `after` at most REACH
    behind, inside one value. Each pattern runs once over the text and the positions are paired by
    bisection: `x.*?y.*?z`, or a search after every x, costs the square of a value flooded with x."""

    def __init__(self, anchor, after, before=None):
        self.anchor, self.after, self.before = anchor, after, before

    def search(self, text):
        anchors = [match.span() for match in self.anchor.finditer(text)]
        afters = [match.start() for match in self.after.finditer(text)] if anchors else []
        if not afters:
            return False
        befores = [match.start() for match in re.finditer(re.escape(self.before), text)] if self.before else []
        if self.before and not befores:
            return False
        seps = [match.start() for match in re.finditer(SEP, text)]
        for start, end in anchors:
            after = _first_at_or_after(afters, end)
            if after is None or after - end > REACH:
                continue
            sep = _first_at_or_after(seps, end)
            if sep is not None and sep < after:
                continue
            if self.before:
                before = _last_before(befores, start - len(self.before) + 1)
                sep = _last_before(seps, start)
                if before is None or start - before > REACH or (sep is not None and sep > before):
                    continue
            return True
        return False


class _InTag:
    """anchor inside an HTML tag: `<` and a letter before it, within REACH, with no `>` or value separator
    between. Looking back from each anchor, which is rare, costs REACH per anchor; a regex reaching forward
    from every `<` paid that per `<`, and a page is full of them."""

    def __init__(self, anchor):
        self.anchor = anchor

    def search(self, text):
        for match in self.anchor.finditer(text):
            head = text[max(0, match.start() - REACH) : match.start()]
            tag = head.rfind('<')
            if tag >= 0 and head[tag + 1 : tag + 2].isalpha() and '>' not in head[tag:] and SEP not in head[tag:]:
                return True
        return False


def _first_at_or_after(positions, at):
    index = bisect_left(positions, at)
    return positions[index] if index < len(positions) else None


def _last_before(positions, at):
    index = bisect_left(positions, at)
    return positions[index - 1] if index else None


# (rule id, pattern, words): the pattern runs only on a window holding one of the words, in lower case.
# Most windows hold none, and a `\b` pattern tried at every word of a long body is the bulk of the cost.
SIGNATURES = (
    ('SQLI_UNION', re.compile(r"\bunion\b[\s(]*\bselect\b", re.IGNORECASE), ('union',)),
    (
        'SQLI_BOOLEAN',
        re.compile(r"['\")]\s*(or|and)\s+['\"]?[\w.]+['\"]?\s*=\s*['\"]?[\w.]+", re.IGNORECASE),
        ('=',),
    ),
    ('SQLI_STACKED', re.compile(r";\s*(drop|insert|update|delete|truncate|alter)\s+\w", re.IGNORECASE), (';',)),
    (
        'SQLI_TIME',
        re.compile(r"\b(sleep|pg_sleep|benchmark|dbms_pipe\.receive_message)\s*\(|\bwaitfor\s+delay\b", re.IGNORECASE),
        ('sleep', 'benchmark', 'dbms_pipe', 'waitfor'),
    ),
    (
        'SQLI_ERROR',
        re.compile(r"\b(extractvalue|updatexml|xmltype|utl_inaddr)\s*\(", re.IGNORECASE),
        ('extractvalue', 'updatexml', 'xmltype', 'utl_inaddr'),
    ),
    ('SQLI_INLINE_COMMENT', re.compile(r"/\*!\d*\s*\w", re.IGNORECASE), ('/*!',)),
    (
        'NOSQL_OPERATOR',
        re.compile(r"[\[{\"']\s*\$(ne|gt|gte|lt|lte|regex|where|in|nin|expr)\s*[\"'\]}:]", re.IGNORECASE),
        ('$',),
    ),
    (
        'GRAPHQL_INTROSPECTION',
        re.compile(r"\b__schema\b\s*[({]|\b__type\s*\(", re.IGNORECASE),
        ('__schema', '__type'),
    ),
    (
        'LDAP_INJECTION',
        re.compile(r"\)\s*\(\s*[|&]\s*\(|\*\)\s*\(\s*(uid|cn|objectclass)\s*=", re.IGNORECASE),
        (')',),
    ),
    (
        'XPATH_INJECTION',
        re.compile(r"\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+\s*\bor\b\s+['\"]|count\s*\(\s*/\*", re.IGNORECASE),
        ('=', 'count'),
    ),
    (
        'SSTI_TEMPLATE',
        _Near(re.compile(r"__class__|__globals__|self\.|config\."), re.compile(r"\}\}"), before='{{'),
        ('{{',),
    ),
    ('SSTI_TEMPLATE', re.compile(r"\$\{\s*\d+\s*\*\s*\d+\s*\}"), ('${',)),
    (
        'XXE_ENTITY',
        re.compile(r"<!ENTITY\s+[^\s\x00]+\s+SYSTEM\b|<!DOCTYPE[^>\x00]+\[\s*<!ENTITY", re.IGNORECASE),
        ('<!',),
    ),
    (
        'HQL_INJECTION',
        _Near(
            re.compile(r"\bfrom\s+\w+\s+where\b", re.IGNORECASE),
            re.compile(r"\b(\d+\s*=\s*\d+|like\s*'%')", re.IGNORECASE),
        ),
        ('where',),
    ),
    ('PATH_TRAVERSAL', re.compile(r"(?:\.\.[/\\]){3}|\.\.[/\\]\.(?:env|git|ssh|aws|htpasswd)\b"), ('../', '..\\')),
    ('PATH_TRAVERSAL', re.compile(r"%2e%2e(?:%2f|%5c|[/\\])", re.IGNORECASE), ('%2e%2e',)),
    (
        'PATH_TRAVERSAL',
        re.compile(
            r"/etc/(?:passwd|shadow)\b|/proc/self/(?:environ|cmdline|mem|maps|fd)\b|(?:win|boot)\.ini\b", re.IGNORECASE
        ),
        ('/etc/', '/proc/', '.ini'),
    ),
    ('LOG4SHELL', re.compile(r"\$\{\s*(?:jndi\s*:|[a-z]{0,4}\$\{)", re.IGNORECASE), ('${',)),
    ('SHELLSHOCK', re.compile(r"\(\s*\)\s*\{\s*[:_]\s*;\s*\}"), ('{',)),
    ('COMMAND_INJECTION', re.compile(r"/dev/(?:tcp|udp)/[\w.-]+/\d"), ('/dev/',)),
    ('COMMAND_INJECTION', re.compile(r"\bnc(?:at)?(?:\s+-\w{1,10}){0,5}\s+-e\s+/", re.IGNORECASE), (' -e',)),
    ('COMMAND_INJECTION', re.compile(r"\bbash\s+-i\s*[<>]&", re.IGNORECASE), (' -i',)),
    (
        'COMMAND_INJECTION',
        re.compile(
            r"\$\(\s*(?:id|whoami|uname|hostname)\b[^)\x00]{0,20}\)|[;|&]\s*(?:id|whoami|uname\s+-a)\s*[;|&#\x00]",
            re.IGNORECASE,
        ),
        ('$(', 'id', 'whoami', 'uname'),
    ),
    (
        'SSRF_METADATA',
        re.compile(
            r"169\.254\.169\.254|\bmetadata\.google\.internal\b|100\.100\.100\.200|fd00:ec2::254|\b2852039166\b"
            r"|0xa9fea9fe|\b(?:gopher|dict|php|expect|phar)://|\bfile:///?(?:etc|proc|windows|c:)",
            re.IGNORECASE,
        ),
        ('169.254', 'metadata.google', '100.100.100.200', 'fd00:ec2', '2852039166', '0xa9fea9fe', '://', 'file:'),
    ),
    (
        'OAST_CALLBACK',
        re.compile(
            r"\.(?:oast\.(?:pro|live|site|online|fun|me)|interact\.sh|interactsh\.com|burpcollaborator\.net"
            r"|oastify\.com|dnslog\.cn|ceye\.io|bxss\.me)\b",
            re.IGNORECASE,
        ),
        ('oast', 'interact', 'burpcollaborator', 'dnslog', 'ceye.io', 'bxss.me'),
    ),
    ('XSS', re.compile(r"<script[\s/>]|\bjavascript\s*:[^\s\x00]", re.IGNORECASE), ('<script', 'javascript')),
    (
        'XSS',
        _InTag(
            re.compile(
                r"[\s/'\"](?:on(?:error|load|mouseover|focus|toggle|begin|animationstart|pointerenter|pageshow)"
                r"|srcdoc)\s*=",
                re.IGNORECASE,
            )
        ),
        ('=',),
    ),
    ('NULL_BYTE', re.compile(r"%00"), ('%00',)),
)

# The shortest text any signature matches; shorter values are skipped.
MIN_LENGTH = 4
_WHITESPACE = re.compile(r"\s+")


def _strip_comments(value: str) -> str:
    """Every `/* … */` replaced by a space, in one pass: a regex `/\\*.*?\\*/` rescans to the end of the
    value from each unclosed `/*`, so a value full of them costs the square of its length."""
    parts, position = [], 0
    while True:
        start = value.find('/*', position)
        end = value.find('*/', start + 2) if start >= 0 else -1
        if end < 0:
            parts.append(value[position:])
            return ' '.join(parts)
        parts.append(value[position:start])
        position = end + 2


def _variants(value: str):
    """The raw value, its percent-decodings, and a comment-stripped form.

    sqlmap's tamper scripts hide a payload behind encoding or an inline comment,
    so matching only the literal query string misses every obfuscated one.
    """
    seen = set()
    current = value
    for _ in range(3):
        if current in seen:
            break
        seen.add(current)
        yield current
        if '/*' in current:
            deobfuscated = _WHITESPACE.sub(' ', _strip_comments(current))
            if deobfuscated not in seen:
                seen.add(deobfuscated)
                yield deobfuscated
        if '%' not in current and '+' not in current:
            break
        current = unquote_plus(current)


def _windows(text: str):
    """Overlapping slices of NAI_SECURITY_SIGNATURE_MAX_BYTES characters, each starting half a slice
    after the last, so padding never pushes a payload of up to half a slice out of reach."""
    size = int(settings.NAI_SECURITY_SIGNATURE_MAX_BYTES)
    step = max(size // 2, 1)
    start = 0
    while True:
        yield text[start : start + size]
        if start + size >= len(text):
            return
        start += step


def _first_match(values) -> str | None:
    parts = [variant for value in values if len(value) >= MIN_LENGTH for variant in _variants(value)]
    if not parts:
        return None
    # A closing separator ends the last value as SEP ends the others, so no pattern needs `$`: a slice
    # edge would satisfy it mid-value.
    for window in _windows(SEP.join(parts) + SEP):
        lowered = window.lower()
        for rule_id, pattern, words in SIGNATURES:
            if any(word in lowered for word in words) and pattern.search(window):
                return rule_id
    return None


def match_signature(value: str) -> str | None:
    """Rule id of the first signature this value matches, or None."""
    return _first_match([value]) if value else None


def _body_text(request) -> str | None:
    """The body, through `request.body` so the view reads the same cached bytes. None when Django
    itself refuses it (over DATA_UPLOAD_MAX_MEMORY_SIZE: the view's own read fails the same way),
    when the stream is already consumed, or when the client hung up."""
    try:
        body = request.body
    except (RequestDataTooBig, RawPostDataException, UnreadablePostError):
        return None
    return body.decode(request.encoding or 'utf-8', errors='replace') if body else None


def _json_strings(text: str) -> list[str]:
    """Every key and string value of a JSON document, decoded, so `\\u0027` is a quote again.
    Keys keep their quotes and colon: NOSQL_OPERATOR matches `"$ne":`. Text that is not JSON
    comes back whole."""
    try:
        node = json.loads(text)
    except (ValueError, RecursionError):
        return [text]
    found, stack = [], [node]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            found.append(node)
        elif isinstance(node, dict):
            for key, value in node.items():
                found.append(json.dumps(key, ensure_ascii=False) + ':')
                stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)
    return found


def _body_values(request) -> list[str]:
    content_type = request.content_type or ''
    if content_type in FORM_CONTENT_TYPES:
        values = []
        for key, items in request.POST.lists():
            values.append(key)
            values.extend(items)
        values.extend(upload.name or '' for uploads in request.FILES.lists() for upload in uploads[1])
        return values
    if content_type in BINARY_CONTENT_TYPES or content_type.startswith(BINARY_PREFIXES):
        return []
    text = _body_text(request)
    if text is None:
        return []
    if 'xml' in content_type:
        # Entities hide quotes and brackets: &apos; OR &apos;1&apos;=&apos;1
        return [text, html.unescape(text)]
    # JSON, and any other text body: an API may parse JSON whatever the Content-Type says.
    return _json_strings(text)


def scan_request(request) -> str | None:
    """Rule id of the first signature matched on any inspected surface, or None.

    Surfaces: the path, the query string, every header, cookie names and values, form fields and
    upload file names, and any other body that is not a binary type (JSON keys and string values,
    XML with its entities decoded, other text as it is). A body Django would refuse for its size is
    not read, and neither is one a view or middleware already consumed.
    """
    values = [request.path, request.META.get('QUERY_STRING', '')]
    values.extend(value for key, value in request.META.items() if key.startswith('HTTP_') and key != 'HTTP_COOKIE')
    for name, value in request.COOKIES.items():
        values.append(name)
        values.append(value)
    values.extend(_body_values(request))
    return _first_match(value for value in values if isinstance(value, str))
