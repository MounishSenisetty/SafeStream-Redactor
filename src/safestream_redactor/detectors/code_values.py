"""Code-profile filter: secret-shaped text in source code that is not a secret.

Source files are full of values that a log redactor rightly treats as secrets
but that, in code, are something else: ``password: form.Password`` is a field
reference, ``token: str`` a type annotation, ``secret: ${{ secrets.X }}`` a
template, ``"_shasum": "e7137…"`` a digest and ``rpmContentFromGzipBase64`` an
identifier. CredData (Samsung) labels such lines as not holding a credential,
and on it they were most of SafeStream's false alarms.

This filter runs only in the ``code`` profile, after every tier has emitted its
detections, and drops a *generic* secret (``SECRET`` from the field, label,
entropy and compound tiers) when the value or its line shows one of the shapes
below. Vendor-format credentials (AWS, GitHub, Slack, JWT, private keys, ...)
are validated by format and are never dropped. A value preceded on its line by
a secret-like key is still dropped only by the reference, type, template, call
and localisation rules, never by the identifier, digest or path rules, so
``API_KEY=6f1c…`` stays a key whatever its shape.

The rules were chosen on a development set built from repositories that are
not in CredData (``benchmarks/credential_dev``); CredData itself is test-only.

Every rule reads at most ``CONTEXT`` characters either side of a detection, on
its own line, which the filter declares to the streaming engine, so streaming
output still equals whole-text output.
"""

from __future__ import annotations

import re

from safestream_redactor.detectors._bigrams import BIGRAM_LLR
from safestream_redactor.detectors.base import StreamingRequirements
from safestream_redactor.entities import Detection, EntityType

CONTEXT = 120

# a secret-like key that labels the value: ``API_KEY=``, ``"token": "``, ``password => '``
_SECRET_KEY = re.compile(
    r"(?i)(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth"
    r"|credential|private[_-]?key)[\w.-]{0,48}[\"']?\s*(?::=|=>|[:=])\s*[\"'`]?\Z"
)
_IDENT = r"[A-Za-z_$][\w$]*"
# ``p.token``, ``this.cfg.Password``, ``gothUser.AccessTokenSecret``
_DOTTED = re.compile(rf"\A{_IDENT}(?:\.{_IDENT})+\Z")
# ``clientSecret``, ``accessToken``: lower camel case, letters only
_LOWER_CAMEL = re.compile(r"\A[a-z]{2,}(?:[A-Z][a-z]{2,})+\Z")
_TYPE_WORDS = frozenset(
    [
        "str",
        "string",
        "bytes",
        "int",
        "integer",
        "bool",
        "boolean",
        "number",
        "any",
        "unknown",
        "object",
        "void",
        "none",
        "null",
        "nil",
        "undefined",
        "uint8array",
        "buffer",
        "char",
        "list",
        "dict",
        "map",
        "array",
        "optional",
        "typeof",
    ]
)
_GENERIC_TYPE = re.compile(r"\A[A-Z]\w*<")
# ``${VAR}``, ``$(cmd)``, ``$VAR``, ``{{ x }}``, ``%s``/``%v``/``%(x)s``, ``%VAR%``,
# ``<your-token>``, ``@{x}``, ``#{x}``
_TEMPLATE = re.compile(
    r"\$\{|\$\(|\A\$[A-Z_][A-Z0-9_]*\Z|\{\{|\A%(?:\(\w+\))?[-+ #0-9.]*[a-zA-Z]\Z"
    r"|\A%[A-Z_][A-Z0-9_]*%\Z|\A<[^<>]+>\Z|[@#]\{"
)
_CRED_WORDS = frozenset(
    [
        "password",
        "passwd",
        "pwd",
        "pass",
        "secret",
        "token",
        "key",
        "apikey",
        "api_key",
        "credential",
        "credentials",
        "auth",
        "changeme",
        "example",
        "sample",
        "dummy",
        "placeholder",
        "test",
        "redacted",
        "hidden",
        "bearer",
        "basic",
    ]
)
# digests and commit ids: hex of a hash length
_HEX = re.compile(r"\A[0-9a-fA-F]+\Z")
_DIGEST_LENGTHS = frozenset({7, 8, 10, 12, 32, 40, 56, 64, 96, 128})
_HASH_WORD = re.compile(
    r"(?i)sha|hash|digest|checksum|commit|integrity|etag|fingerprint|revision|\brev\b"
)
# base64 of a file: PNG, JPEG, GIF, SVG, XML, PDF, ZIP, WOFF/TTF
_FILE_MAGIC = ("iVBORw0KGgo", "/9j/", "R0lGOD", "PHN2Zy", "PD94bWwg", "JVBERi0", "UEsDB", "d09GR")
_NAME_SHAPE = re.compile(r"\A[A-Za-z][A-Za-z0-9]*(?:[-_.][A-Za-z0-9]+)*\Z")
_DEREF = re.compile(r"[&*][A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*")
_CALL = re.compile(rf"\A{_IDENT}(?:(?:\.|::){_IDENT})*\(")
_HASH_KEY = re.compile(
    r"(?i)(?:hash|digest|sha\d*|checksum|fingerprint|md5)[\"']?\s*(?::=|=>|[:=])\s*[\"'`]?\Z"
)
_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+")
# a word, by letter pairs: random letters average well below this (about 5% of
# random strings of a word's length reach it, against 82% of identifier words)
_WORDLIKE = 0.5


def _is_word(w: str) -> bool:
    """A real word, not random letters of the same case pattern (CredData keeps
    the case pattern of an obfuscated value, so the case alone proves nothing)."""
    w = w.lower()
    if len(w) < 3 or not w.isascii() or not w.isalpha():
        return False
    return sum(BIGRAM_LLR[w[i : i + 2]] for i in range(len(w) - 1)) / (len(w) - 1) >= _WORDLIKE


def _line_context(text: str, start: int, end: int) -> tuple[str, str]:
    left = text[max(0, start - CONTEXT) : start]
    left = left[left.rfind("\n") + 1 :]
    right = text[end : end + CONTEXT]
    nl = right.find("\n")
    return left, right if nl < 0 else right[:nl]


def _quoted(left: str) -> bool:
    """The value is a string literal, or sits inside one (``"host=db password=x"``)."""
    return bool(left) and (
        left[-1] in "\"'`" or left.count('"') % 2 == 1 or left.count("'") % 2 == 1
    )


def _wordy(token: str) -> bool:
    """Built from real words: ``rpmContentFromGzipBase64``,
    ``default_mirror1_whoami5_8080``, ``listener-web2-http-4b29…``. A random
    key splits into short fragments, not three or more vowelled words."""
    words = [w for w in _WORD.findall(token) if w.isalpha()]
    long_words = [w for w in words if _is_word(w)]
    if len(long_words) < 3:
        return False
    alpha = sum(len(w) for w in words)
    return sum(len(w) for w in long_words) >= 0.6 * alpha


def _named(token: str) -> bool:
    """A name made of words: PascalCase or UPPER_SNAKE identifiers and
    separator-joined words, each segment a vowelled word of 3+ letters (digit
    segments of up to 4 digits allowed). A generated value has short or vowelless
    fragments somewhere."""
    if not _NAME_SHAPE.match(token):
        return False
    segs = [w for w in _WORD.findall(token)]
    alpha = [w for w in segs if w.isalpha()]
    if len(alpha) < 2 or any(len(w) > 4 for w in segs if w.isdigit()):
        return False
    weak = sum(1 for w in alpha if not _is_word(w))
    # one short part is allowed in a longer name (``UserByIdPipe``)
    return weak == 0 or (weak == 1 and len(alpha) >= 3)


def _named_parts(ref: str) -> bool:
    """Each part of a reference (``p.token``, ``this.cfg.Password``,
    ``Rack::Protection.token``) is a word-built name or a short handle such as
    ``p``, ``t``, ``db``; an obfuscated value's parts are random letters."""
    parts = [p for p in re.split(r"[.:&*$]+", ref) if p]
    return bool(parts) and all(len(p) <= 2 or _all_words(p) for p in parts)


def _all_words(token: str) -> bool:
    """Every letter part is a word; a name of three or more parts may carry one
    abbreviation (``rpmContentFromGzip``)."""
    alpha = [w for w in _WORD.findall(token) if w.isalpha()]
    misses = sum(1 for w in alpha if not _is_word(w))
    return misses == 0 or (misses == 1 and len(alpha) >= 3)


def _path_like(token: str, min_parts: int = 3) -> bool:
    """``org/x/sys/unix``, ``default/basic-auth``: lower-case path segments."""
    parts = [p for p in token.split("/") if p]
    return (
        "/" in token
        and len(parts) >= min_parts
        and all(re.fullmatch(r"[a-z0-9_.+-]+", p) and _all_words(p) for p in parts)
    )


# a printf verb anywhere in the value: ``"%[3]s"``, ``"key=%s&x=1"``
_FORMAT_VERB = re.compile(r"%(?:\[\d+\])?[-+ #0-9.]*[sdvqxf]\b")
# the key a value is assigned to: ``AppSecret: ``, ``"client_secret" => ``
_KEY_BEFORE = re.compile(r"([A-Za-z_][\w.-]*)[\"']?\s*(?::=|=>|[:=])\s*[\"'`]?\Z")
_PRIVATE_KEY = re.compile(r"(?i)priv(?:ate)?[-_ ]?key[\"']?\s*(?::=|=>|[:=])\s*[\"'`]?\Z")
_PUBLIC = re.compile(
    r"(?i)(?:public|peer)[-_ ]?key|\bpub(?:lic)?\b[\"']?\s*[:=]|BEGIN [A-Z ]*PUBLIC KEY"
    r"|BEGIN (?:DH|EC) PARAMETERS|BEGIN CERTIFICATE"
)
_LITERALS = frozenset(["true", "false", "yes", "no", "on", "off"])
# language keywords that start an expression: ``$token = new Token(``, ``= async (``
_KEYWORDS = frozenset(["new", "async", "await", "function", "return", "this", "self", "lambda"])
# an RPC schema constructor id (Telegram TL): ``dh_gen_retry#46dc1fb9``
_SCHEMA_ID = re.compile(r"\A[\w.]+#[0-9a-f]{8}\Z")
# where English "pass" opens a comment: ``// second pass: mark roots``
_COMMENT_PASS = re.compile(r"(?i)(?://|/\*|\A\s*#|\A\s*\*).*\bpass\s*:\s*\Z")
# base64 that is file content or a public key, not a secret
_DATA_URI = re.compile(
    r"(?i)data:[\w/+.-]*(?:;[\w=:-]+)*;base64,\Z|sourceMappingURL=|\"(?:image|font|audio|video)/[\w+.-]+\":"
)
_SSH_PUBLIC = ("AAAAB3NzaC1", "AAAAC3NzaC1", "AAAAE2VjZHNh")
_PLACEHOLDER_SHAPE = re.compile(
    r"(?i)\A(?:test|demo|token|refresh|secret|pass(?:word)?|key)\d+\Z|\A\d+(?:token|pass|secret|key)\Z"
    r"|\A[x*]{3,}(?:[-_.][x*]{3,})*\Z|(?:\A|[-_ ])(?:your|here|replace|changeme)(?:[-_ ]|\Z)"
)
# a credential-shaped word standing in for one in a URL: ``user:password@host``
_URL_PLACEHOLDERS = frozenset(["password", "passwd", "pass", "pwd", "secret", "user", "username"])
_NUMERIC = re.compile(r"\A[-+]?(?:0x[0-9a-fA-F]+|\d{1,8})\Z")
_SEMVER = re.compile(r"\A[~^=<>v]*\d+\.\d+(?:\.\d+)?(?:[-+.][\w.]+)?\Z")
_MARKER = re.compile(r"\A(?:#{2,}|%{2,}|@{2,}|_{2,})[A-Za-z_]\w*(?:#{2,}|%{2,}|@{2,}|_{2,})\Z")
# values that test suites and docs use in place of a credential (as in the allowlists
# of common secret scanners); a real secret is not one of these
_PLACEHOLDERS = frozenset(
    [
        "foo",
        "bar",
        "baz",
        "qux",
        "foobar",
        "asdf",
        "asdfgh",
        "qwerty",
        "qwerty123",
        "abc",
        "abc123",
        "abcdef",
        "admin",
        "admin123",
        "root",
        "toor",
        "guest",
        "letmein",
        "welcome",
        "changeit",
        "secret123",
        "password1",
        "password123",
        "pass123",
        "pa55word",
        "p@ssw0rd",
        "xxx",
        "xxxx",
        "xxxxx",
        "xxxxxx",
    ]
)
_PLACEHOLDER_PREFIX = re.compile(r"(?i)\A(?:my|some|your|fake|dummy|sample|example|mock|test)[-_]")


def _code_syntax(raw: str, v: str, left: str) -> bool:
    """Structural signs that the "value" is code, judged without asking whether it
    reads as a word (so the rule does not depend on how a corpus obfuscates values):
    nothing left once quotes go (``''``), a literal (``TRUE;``), whitespace inside
    (``"Test Secret"``), a comparison (``==ONEPASS``), a message send or index
    (``[self``), a call (``clone(``), a nullable type (``String!``), or the key's
    own name (``AppSecret: appSecret``)."""
    if not v or v.lower() in _LITERALS or v.lower() in _KEYWORDS or re.search(r"\s", v):
        return True
    if v.startswith(("@", "$", "/")) or "://" in v or re.match(r"\d+:", v):
        return True  # ``@token``, ``$$MD5``, ``/decode``, a URL, ``166:missing``
    if _PLACEHOLDER_SHAPE.search(v):
        return True  # ``test1234``, ``xxxx-xxxx-xxxx``, ``-your-auth-token-here-``
    if "[" in v or "]" in v or v.endswith("{") or _SCHEMA_ID.match(v) or _COMMENT_PASS.search(left):
        return True  # ``tokens["x"]``, ``progressHandler:nil]``, a TL id, a comment
    if _DATA_URI.search(left) or v.startswith(_SSH_PUBLIC):
        return True
    if raw.startswith(("=", ":")) or v.startswith(("[", "(", '@"', "@'")):
        return True  # ``==ONEPASS``, ``Token::ILLEGAL``, ``[self``, ``@"x"``
    if "(" in v or "->" in v:
        return True
    if _NUMERIC.match(v) or _SEMVER.match(v) or _MARKER.match(v):
        return True  # ``0x40000``, ``-0x7``, ``^2.2.1``, ``###ORACLE_PWD###``, ``%%PWD%%``
    if v.lower() in _PLACEHOLDERS or _PLACEHOLDER_PREFIX.match(v):
        return True  # well-known test values: ``123456``, ``asdf``, ``some_api_key``
    if v[-1] in "!?" and v[:-1].lower() in _TYPE_WORDS:
        return True
    m = _KEY_BEFORE.search(left)
    norm = re.sub(r"[^a-z0-9]", "", v.lower())
    if not m or len(norm) < 3:
        return False
    return norm == re.sub(r"[^a-z0-9]", "", m.group(1).split(".")[-1].lower())


def not_a_secret(text: str, det: Detection) -> bool:
    """True when the generic secret ``det`` is a code construct, not a value."""
    value = text[det.start : det.end]
    left, right = _line_context(text, det.start, det.end)
    v = value.strip("\"'`").rstrip(",;:)]}").strip("\"'`")
    low = v.lower()
    if _HASH_KEY.search(left):
        return True  # ``token_hash: …``, ``password_digest =``: a hash of the secret
    # translated UI labels: ``"access_token": "Åtkomsttoken"``
    if any(c.isalpha() and not c.isascii() for c in v):
        return True
    # localisation strings: a translated label, no ASCII letter or digit at all
    if v and not re.search(r"[A-Za-z0-9]", v):
        return True
    if (_CALL.match(v) or _DEREF.fullmatch(v)) and _named_parts(v.split("(")[0]):
        return True  # ``decodeBase64(…``, ``&value``: code, not a literal
    if _named(v) or _path_like(v, 2):
        return True  # ``CatsService``, ``MISSING_DEP``, ``token-value``, ``basic-auth-secret``
    if low in _TYPE_WORDS or _GENERIC_TYPE.match(v) or low in _CRED_WORDS:
        return True
    if _TEMPLATE.search(v) or _FORMAT_VERB.search(v):
        return True
    if _code_syntax(value, v, left) or "::" in v:
        return True
    if value.startswith("`") and right[:1].isspace():
        return True  # shell command substitution: ``KEY=`echo $X | rev```
    if _PRIVATE_KEY.search(left) and len(v) < 32:
        return True  # key material is long; ``PrivateKey=ALICE_cf_sect163r1`` names a key
    if _PUBLIC.search(left) or v.upper().endswith("_PUB"):
        return True  # public-key material: ``PublicKey=``, ``-----BEGIN PUBLIC KEY-----``
    rstrip = right.lstrip()
    if rstrip.startswith(("(", "{")) and re.fullmatch(rf"{_IDENT}(?:\.{_IDENT})*", v):
        return True  # a call or literal: ``getpass(...)``, ``yaml_token_t{``
    if re.match(r":\d+:", rstrip) or re.fullmatch(r"[A-Za-z]\w*_\w*_\w*=", v):
        return True  # error tables ``X_R_WRONG:200:``, ``OBJ_id_x=`` assignments
    if not _quoted(left) and (_DOTTED.match(v) or _LOWER_CAMEL.match(v)) and _named_parts(v):
        return True  # a reference to a variable or field
    if det.source not in ("entropy", "compound_secret"):
        return False
    # shape rules for statistical tiers; a secret-like key on the line keeps the value
    if _SECRET_KEY.search(left):
        return False
    if "://" in left and not re.search(r"\s", left[left.rfind("://") :]):
        return True  # part of a URL (credentials in URLs are their own type)
    if v.startswith(_FILE_MAGIC):
        return True
    if _HEX.match(v) and (len(v) in _DIGEST_LENGTHS or _HASH_WORD.search(left)):
        return True
    return _path_like(v) or _wordy(v)


# generic credentials, judged by context; vendor formats are validated by shape
_GENERIC = frozenset({EntityType.SECRET, EntityType.API_KEY})


class CodeValueFilter:
    """Not a detector: emits nothing, but is listed with the tiers so the engine
    sizes the streaming overlap for the context it reads (see module docstring)."""

    name = "code_filter"
    requirements = StreamingRequirements(max_span=0, left_context=CONTEXT, right_context=CONTEXT)

    def detect(self, text: str) -> list[Detection]:
        return []

    @staticmethod
    def apply(text: str, detections: list[Detection]) -> list[Detection]:
        return [
            d
            for d in detections
            if not (d.entity_type in _GENERIC and not_a_secret(text, d))
            and not (d.entity_type is EntityType.URL_CREDENTIALS and _url_placeholder(text, d))
        ]


def _url_placeholder(text: str, det: Detection) -> bool:
    """``postgresql://user:password@host``: documentation, not a credential."""
    v = text[det.start : det.end].strip("[]")
    pw = v.rsplit(":", 1)[-1].split("@", 1)[0] if ":" in v else v
    return pw.lower() in _URL_PLACEHOLDERS or pw.lower() in _PLACEHOLDERS
