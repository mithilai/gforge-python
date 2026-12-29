"""GForge secret-scanning engine.

This module is intentionally self-contained: it imports only the standard
library, so the installer can copy it verbatim into ``~/.gforge/hooks`` and run
it as a pre-commit hook without depending on the Python environment GForge was
installed into (whose path changes across virtualenvs and interpreter upgrades).

It never prints matched secret values - only file paths, line numbers, and rule
identifiers.

Ported from the Node.js original by Gaurang Joshi, Shrey Tandel, and Dwij
Acharya (https://github.com/psspl-gaurang/gforge), Apache-2.0. The detection
strategy and heuristics below are that project's; see ``NOTICE``.
"""

from __future__ import annotations

import json
import math
import os
import re
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable, Dict, List, Optional, Pattern, Sequence, Tuple

# Baked at install time (see ``get_scanner_content`` in hooks.py). Left as a
# literal placeholder in source; only used for the update-available notice.
RUNNING_VERSION = "__GFORGE_VERSION__"

# The PyPI project (pip/registry target) and the import package are different
# names; this module is standalone, so it carries both itself.
DISTRIBUTION_NAME = "gforge-python"
PACKAGE_NAME = "gforge"


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule_id: str
    description: str


@dataclass(frozen=True)
class GitleaksResult:
    available: bool
    leaks: bool
    errored: bool = False


@dataclass(frozen=True)
class ScanResult:
    findings: List[Finding] = field(default_factory=list)
    gitleaks: GitleaksResult = GitleaksResult(available=False, leaks=False)


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    regex: Pattern[str]


# ---------------------------------------------------------------------------
# Provider / value-shape rules (high confidence). Ported and adapted from the
# well-known gitleaks ruleset. Each regex is matched per line.
# ---------------------------------------------------------------------------
PROVIDER_RULES: Tuple[Rule, ...] = (
    Rule(
        "private-key",
        "Private key block",
        re.compile(r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY(?: BLOCK)?-----"),
    ),
    Rule(
        "aws-access-key-id",
        "AWS access key ID",
        re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|A3T[A-Z0-9])[A-Z0-9]{16}\b"),
    ),
    Rule(
        "github-pat", "GitHub personal access token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")
    ),
    Rule(
        "github-fine-grained-pat",
        "GitHub fine-grained token",
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    ),
    Rule("gitlab-pat", "GitLab personal access token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    Rule("slack-token", "Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    Rule("slack-app-token", "Slack app token", re.compile(r"\bxapp-[0-9]-[A-Za-z0-9-]{10,}\b")),
    Rule(
        "slack-webhook",
        "Slack webhook URL",
        re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+"),
    ),
    Rule(
        "stripe-secret-key",
        "Stripe secret/restricted key",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    ),
    Rule("google-api-key", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    Rule(
        "gcp-oauth-secret",
        "Google OAuth client secret",
        re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}\b"),
    ),
    Rule("twilio-api-key", "Twilio API key/SID", re.compile(r"\b(?:SK|AC)[0-9a-fA-F]{32}\b")),
    Rule(
        "sendgrid-key",
        "SendGrid API key",
        re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
    ),
    Rule("mailgun-key", "Mailgun API key", re.compile(r"\bkey-[0-9a-zA-Z]{32}\b")),
    Rule("mailchimp-key", "Mailchimp API key", re.compile(r"\b[0-9a-f]{32}-us[0-9]{1,2}\b")),
    Rule("npm-token", "npm access token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    Rule("pypi-token", "PyPI upload token", re.compile(r"\bpypi-AgEIcHlwaS[A-Za-z0-9_-]{50,}\b")),
    Rule("openai-key", "OpenAI API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    Rule("anthropic-key", "Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    Rule("digitalocean-token", "DigitalOcean token", re.compile(r"\bdo[oprt]_v1_[a-f0-9]{64}\b")),
    Rule(
        "doppler-token", "Doppler token", re.compile(r"\bdp\.(?:pt|st|ct|sa)\.[A-Za-z0-9]{40,}\b")
    ),
    Rule(
        "shopify-token",
        "Shopify access token",
        re.compile(r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b"),
    ),
    Rule(
        "square-token",
        "Square access token",
        re.compile(r"\b(?:sq0atp-[A-Za-z0-9_-]{22}|EAAA[A-Za-z0-9_-]{60})\b"),
    ),
    Rule(
        "telegram-bot-token",
        "Telegram bot token",
        re.compile(r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{33}\b"),
    ),
    Rule(
        "jwt",
        "JSON Web Token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
)
URL_CREDENTIALS_RE = re.compile(
    r"\b[a-z][a-z0-9+.-]{0,30}://[^/\s:@]+:([^/\s:@]{3,})@", re.IGNORECASE
)
# The whole password is a variable or a mask: ${VAR}, $VAR, {var}, <password>, ***.
# "$ecret99!" is not, because the match must cover all of it.
URL_PASSWORD_REFERENCE_RE = re.compile(
    r"\$?\{.*\}|\$[A-Z_][A-Z0-9_]*|\$[a-z]+(?:_[a-z]+)+|<.*>|%[A-Za-z_]+%|\*+|\.{3}"
)

# Generic credential-keyword assignment (e.g. DB_PASS=..., password: "..."),
# handled specially so the assigned VALUE can be classified. A hardcoded literal
# is flagged, but a reference such as os.environ["DB_PASSWORD"], a function call,
# or an interpolation is NOT - blocking well-written config would defeat the
# purpose and train developers to bypass the hook.
GENERIC_SECRET_RULE_ID = "generic-secret-assignment"
GENERIC_SECRET_DESCRIPTION = "hardcoded value assigned to a credential keyword"

GENERIC_KEYWORD_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(?:passwd|password|passphrase|pwd|pass|secret(?:[_-]?key)?|token|access[_-]?token"
    r"|auth(?:[_-]?token)?|authorization|bearer|api[_-]?key|apikey|access[_-]?key"
    r"|client[_-]?secret|private[_-]?key|encryption[_-]?key|signing[_-]?key|session[_-]?key"
    r"|connection[_-]?string|conn[_-]?str|credentials?)"
    r"[\"'`]?\s*[:=]\s*(?=\S)",
    re.IGNORECASE,
)
VALUE_PLACEHOLDER_RE = re.compile(
    r"^(your|your[-_ ][a-z_ -]+|my|the|changeme|change[_-]?me|example|placeholder|redacted|dummy|sample|test"
    r"|none|null|nil|undefined|true|false|xxx+|x{3,}|\*+|todo|tbd|password|passwd|pass|secret"
    r"|token|value|string|auth|authorization|key|apikey|api[_-]?key|credentials?)$",
    re.IGNORECASE,
)
VALUE_REFERENCE_ROOT_RE = re.compile(
    r"^(process|import|globalThis|window|os|System|Deno|ENV|env|config|configService"
    r"|vault|secret|secrets|settings)$",
    re.IGNORECASE,
)
# An Authorization value names its scheme before the credential ("Bearer <jwt>",
# "Basic <base64>"). The scheme is a label, so judge what FOLLOWS it: a real
# token after it must still flag, a bare scheme name must not.
AUTH_SCHEME_PREFIX_RE = re.compile(
    r"^(?:bearer|basic|digest|negotiate|oauth|jwt|token|apikey|api[_-]?key)\b[\s:]*",
    re.IGNORECASE,
)
# Expression punctuation cannot begin a credential literal. Catches the wreckage
# left when a keyword sat inside a string literal and the capture therefore
# starts at a stray quote. "=" is the rest of a comparison (token === other).
VALUE_FRAGMENT_START_RE = re.compile(r"^[,;:)\]}?=]")
# A language string-prefix (Python f/r/b/u and combinations) directly before a quote.
STRING_PREFIX_RE = re.compile(r"^(?:[fFrRbBuU]{1,2})(?=[\"'`])")
INTERPOLATION_RE = re.compile(r"\$\{|\{\{|%\(|<%|#\{|\{[A-Za-z_][A-Za-z0-9_.]*\}")
UNQUOTED_VALUE_SPLIT_RE = re.compile(r"[\s,;)}\]]")
TRAILING_QUOTES_RE = re.compile(r"[\"'`]+[:.,!?]*$")
ENV_NAME_PLACEHOLDER_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")
ANGLE_PLACEHOLDER_RE = re.compile(r"^<.*>$")
LINE_SPLIT_RE = re.compile(r"\r?\n")

# A route/path template ("changepassword/:uuid") is a placeholder, not a value.
# Every segment must be a plain lowercase word or a :param - one mixed-case or
# random-looking segment means the path carries a real token and stays eligible,
# so a secret appended to a route prefix is still caught.
ROUTE_SEGMENT_RE = re.compile(r"^[a-z][a-z0-9-]*$")
ROUTE_SEGMENT_MAX_LENGTH = 20  # real route words; secrets run longer
# Below IDENTIFIER_MIN_VOWEL_RATIO because compound route words are vowel-poor
# ("changepassword" is 0.286), while random lowercase letters sit near 0.19.
ROUTE_MIN_VOWEL_RATIO = 0.25
ROUTE_PARAM_RE = re.compile(r"[/]:[A-Za-z_]")

# A constant whose value merely restates its own name is a label, not a
# credential: CALL_HISTORY_..._SESSION_KEY = "call-history-skip-default-filters".
# Only the "value is spelled out inside the key" direction counts - a random
# secret cannot appear inside the identifier that names it, whereas the reverse
# would suppress a real one (AUTH = "s3cr3tAuthValue123").
KEY_IDENTIFIER_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_.$-]*)\s*[\"'`]?\s*[:=]\s*$")
# How much of the line around a keyword is judged. Without a limit, a minified
# bundle (one line, thousands of keywords) would take minutes.
KEY_CONTEXT_LENGTH = 200
VALUE_CONTEXT_LENGTH = 1000

# An unquoted value that is a reference: {name}, <name>, or name["key"].
VALUE_REFERENCE_START_RE = re.compile(
    r"^(?:(?:\{[A-Za-z_][A-Za-z0-9_.]*\}|<[^<>]+>)(?![A-Za-z0-9!])"
    r"|[A-Za-z_$][A-Za-z0-9_$]*\[([\"'])[^\"'\]]*\1\])"
)
# In code: a type or a subscript, Optional[str] / tokens[index].
CODE_SUBSCRIPT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*\[(?:[^\]]+\]|$)")
# In code, "password: str = <value>": the value is what follows the annotation.
CODE_ANNOTATION_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_.]*(?:\[.*?\])?(?:\s*\|\s*[A-Za-z0-9_.\[\]]+)*\s*=(?![=>])\s*(?=\S)"
)
F_STRING_REFERENCE_RE = re.compile(r"^[rR]?[fF][rR]?([\"'])(?:(?!\1).)*\{[A-Za-z_]")
# The brackets, string literals and bare words of a collection.
COLLECTION_TOKEN_RE = re.compile(r"[\[{]|[\]}]|([\"'`])(?:(?!\1).)*\1|[^\s\"'`\[\]{},:]+")
COLLECTION_KEY_END_RE = re.compile(r"\s*:")
CALL_OR_SUBSCRIPT_RE = re.compile(r"[A-Za-z0-9_)\]]\[$|\($")
# cond ? "Hide password" : <value> - the keyword is the text of the other branch.
STRING_LITERAL_RE = re.compile(r"([\"'`])(?:(?!\1).)*\1")
TERNARY_LABEL_RE = re.compile(r"\?\s*([\"'`])[^\"'`]*\1\s*:\s*$")
# "Treat it like a password: don't put it in a chat" - a sentence, not a value.
PROSE_RE = re.compile(r"^[a-z]{1,12}(?:'[a-z]+)?(?:,?\s+[A-Za-z][A-Za-z']*[,.;]?){2}")
PROSE_EXTENSIONS = (".md", ".markdown", ".rst", ".adoc")
# The three values the web platform defines for fetch()'s `credentials` option.
FETCH_CREDENTIALS_KEY_RE = re.compile(r"credentials[\"'`]?\s*[:=]\s*$")
FETCH_CREDENTIALS_MODES = frozenset({"omit", "same-origin", "include"})
# The GitHub Actions permission `id-token: write`, and the levels it can take.
ID_TOKEN_PERMISSION_KEY_RE = re.compile(r"(?<![A-Za-z0-9_-])id-token\s*:\s*$")
ID_TOKEN_PERMISSIONS = frozenset({"read", "write", "none"})

# ---------------------------------------------------------------------------
# Entropy detection for high-entropy strings that carry no recognizable name.
# ---------------------------------------------------------------------------
ENTROPY_MIN_LENGTH = 20
ENTROPY_THRESHOLD = 4.2  # pure hex/decimal/UUID cannot reach this; base64-like secrets do
ENTROPY_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
# A path segment is identifier-shaped: optionally dot-prefixed, letter-initial,
# and carrying few digits. Random base64 segments fail on digit density.
PATH_SEGMENT_RE = re.compile(r"^\.?[A-Za-z][A-Za-z0-9_.-]*$")
PATH_SEGMENT_MAX_DIGITS = 2
PATH_SEGMENT_MAX_DIGIT_RATIO = 0.15
IDENTIFIER_MIN_VOWEL_RATIO = 0.3  # English words ~40% vowels; random secrets ~16%
NAME_SEGMENT_MIN_CHECK_LENGTH = 8  # shorter path segments (src, api, v2) can't be secrets
IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SCREAMING_SNAKE_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
DIGIT_RE = re.compile(r"[0-9]")
VOWEL_RE = re.compile(r"[aeiouAEIOU]")
LOWER_VOWEL_RE = re.compile(r"[aeiou]")
NON_LETTER_RE = re.compile(r"[^A-Za-z]")
NON_LOWER_RE = re.compile(r"[^a-z]")
# Words change character class rarely (Windows|Power|Shell), random strings at
# almost every character, so the average run length separates the two. A random
# single-case string (base32) has long runs too, but it also has digits scattered
# through it, few vowels and long stretches of consonants.
WORD_RUN_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
WORD_SEPARATOR_RE = re.compile(r"[^A-Za-z0-9]+")
WORD_VOWEL_RE = re.compile(r"[aeiouy]", re.IGNORECASE)
NOT_A_WORD_RE = re.compile(r"[b-df-hj-np-tv-xz]{5}|[a-z]{21}", re.IGNORECASE)
SCATTERED_DIGITS_RE = re.compile(r"[0-9][A-Za-z]+[0-9]")
NAME_MIN_RUN_LENGTH = 3  # the whole name, short parts such as "v2" included
WORD_MIN_RUN_LENGTH = 4  # one part long enough to be a secret
SHORT_PART_MIN_RUN_LENGTH = 2  # a part of five to seven characters
SHORT_PART_MIN_LENGTH = 5
WORD_MIN_VOWEL_RATIO = 0.25
NAME_MAX_DIGIT_RATIO = 0.25
NUMBER_MAX_LENGTH = 14  # a timestamp such as 20261121093000
# Base64 of the PNG, JPEG, GIF and WebP file signatures: an embedded image.
IMAGE_BASE64_PREFIXES = ("iVBORw0KGgo", "/9j/", "R0lGOD", "UklGR")

LOCKFILE_NAMES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "composer.lock",
        "gemfile.lock",
        "go.sum",
        "cargo.lock",
        "poetry.lock",
        "pdm.lock",
        "uv.lock",
        "pipfile.lock",
        "podfile.lock",
        "flake.lock",
        ".terraform.lock.hcl",
    }
)

# Known source-code file types, where unquoted bare identifiers are variable
# references. Anything else (.env, .yml, .ini, .properties, .txt, ...) is treated
# as a config/literal file.
CODE_EXTENSIONS = frozenset(
    {
        "js",
        "jsx",
        "ts",
        "tsx",
        "mjs",
        "cjs",
        "py",
        "pyi",
        "rb",
        "go",
        "java",
        "kt",
        "kts",
        "php",
        "cs",
        "cpp",
        "cc",
        "cxx",
        "c",
        "h",
        "hpp",
        "rs",
        "swift",
        "scala",
        "dart",
        "lua",
        "pl",
        "pm",
        "r",
        "mm",
        "vue",
        "svelte",
        "groovy",
        "clj",
        "ex",
        "exs",
    }
)

# ---------------------------------------------------------------------------
# Secret-file rules: files that should essentially never be committed.
# ---------------------------------------------------------------------------
ALLOWED_ENV_SUFFIXES = frozenset(
    {
        "example",
        "sample",
        "template",
        "dist",
        "defaults",
        "tpl",
        "test",
    }
)
SECRET_FILE_NAMES = frozenset(
    {
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        ".git-credentials",
        ".htpasswd",
        ".pgpass",
        ".netrc",
        "credentials",
    }
)
SECRET_FILE_EXTENSIONS = (".p12", ".pfx", ".pkcs12", ".keystore", ".jks", ".ppk", ".kdbx")

INLINE_ALLOW_RE = re.compile(r"(?:gforge|gitleaks):allow", re.IGNORECASE)

TWILIO_CONTEXT_RE = re.compile(r"twilio", re.IGNORECASE)
TWILIO_SID_RE = re.compile(r"\b(?:AC|SK)[0-9a-fA-F]{32}\b")
TWILIO_BARE_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])[0-9a-fA-F]{32}(?![A-Za-z0-9])")

AllowlistMatcher = Callable[[str], bool]
FileReader = Callable[[str], Optional[str]]


# ---------------------------------------------------------------------------
# Value classification
# ---------------------------------------------------------------------------
def _ratio_of(text: str, pattern: Pattern[str]) -> float:
    if not text:
        return 0.0
    return len(pattern.findall(text)) / len(text)


def _basename(file_path: str) -> str:
    """Basename for a git-style path, tolerating either separator."""
    return PurePosixPath(file_path.replace("\\", "/")).name


def _looks_like_route_segment(segment: str) -> bool:
    """A route segment is a WORD, not a blob.

    Lowercase is not enough on its own: hex beginning a-f ("a3f9b2c8...") and an
    all-lowercase token are lowercase too, and entropy cannot separate them (24
    random lowercase letters score under the 4.2 gate). Length, digit density,
    and vowel ratio can - so a secret cannot ride into the allowlist behind a
    route prefix.
    """
    word = segment[1:] if segment.startswith(":") else segment
    if not ROUTE_SEGMENT_RE.match(word):
        return False
    if len(word) > ROUTE_SEGMENT_MAX_LENGTH:
        return False

    digits = len(DIGIT_RE.findall(word))
    if digits > PATH_SEGMENT_MAX_DIGITS and digits / len(word) > PATH_SEGMENT_MAX_DIGIT_RATIO:
        return False
    if len(word) < NAME_SEGMENT_MIN_CHECK_LENGTH:
        return True  # api, v1, uuid

    letters = NON_LOWER_RE.sub("", word)
    return bool(letters) and _ratio_of(letters, LOWER_VOWEL_RE) >= ROUTE_MIN_VOWEL_RATIO


def looks_like_route_template(value: str) -> bool:
    if not ROUTE_PARAM_RE.search(value):
        return False
    segments = [segment for segment in value.split("/") if segment]
    return all(_looks_like_route_segment(segment) for segment in segments)


def echoes_its_key(value: str, key_context: str) -> bool:
    """True when the value merely restates the identifier it is assigned to."""
    if not key_context:
        return False
    key = KEY_IDENTIFIER_RE.search(key_context)
    if not key:
        return False

    def flatten(text: str) -> str:
        return re.sub(r"[^a-z0-9]", "", text.lower())

    flat_value = flatten(value)
    return len(flat_value) >= 4 and flat_value in flatten(key.group(1))


def _is_label(literal: str) -> bool:
    """Plain words ("Show password"), as opposed to anything holding a digit."""
    return not DIGIT_RE.search(literal) and reads_as_words(literal)


def _collection_elements(text: str, code_file: bool) -> List[str]:
    """Values of the list or dict that opens ``text``: not keys, call arguments or
    subscripts. In code only string literals are values; elsewhere bare words are too."""
    elements = []
    depth = 0
    for token in COLLECTION_TOKEN_RE.finditer(text):
        if token.group() in ("[", "{"):
            depth += 1
        elif token.group() in ("]", "}"):
            depth -= 1
            if depth == 0:
                break
        elif (
            (token.group(1) or not code_file)
            and not COLLECTION_KEY_END_RE.match(text, token.end())
            and not CALL_OR_SUBSCRIPT_RE.search(text[max(0, token.start() - 2) : token.start()])
        ):
            elements.append(token.group())
    return elements


def looks_like_hardcoded_secret(
    raw_value: str,
    code_file: bool = False,
    key_context: str = "",
    prose_file: bool = False,
) -> bool:
    """Is the value assigned to a credential keyword a hardcoded literal?

    Returns ``False`` for references, interpolations, placeholders, and labels -
    flagging those would block correct code and train developers to bypass the
    hook.
    """
    value = str(raw_value).strip()
    if TERNARY_LABEL_RE.search(key_context):
        literal = STRING_LITERAL_RE.match(value)
        if literal and _is_label(literal.group()):
            return False
    if code_file and key_context.rstrip().endswith(":"):
        value = CODE_ANNOTATION_RE.sub("", value, count=1)
    if F_STRING_REFERENCE_RE.match(value):
        return False
    # Strip a language string-prefix so the quote is recognized: f"Bearer {t}", rb'...'.
    value = STRING_PREFIX_RE.sub("", value, count=1)

    quote = value[0] if value else ""
    quoted = quote in ('"', "'", "`")
    if quoted:
        end = value.find(quote, 1)
        # No closing quote: this quote CLOSES a string the keyword sat inside, so
        # the ':' was prose, not an assignment operator. A real `password = "...`
        # without a closing quote is a syntax error, whereas
        # `log.error('failed to clear auth:', err)` is everyday code.
        if end == -1:
            return False
        value = value[1:end]

    # Drop the scheme label so the credential itself is judged.
    value = AUTH_SCHEME_PREFIX_RE.sub("", value).strip()

    if not quoted:
        if VALUE_REFERENCE_START_RE.match(value):
            return False
        if code_file and CODE_SUBSCRIPT_RE.match(value):
            return False
        if (code_file or prose_file) and PROSE_RE.match(value):
            return False
        if value.startswith(("[", "{")):
            return any(
                not _is_label(element) and looks_like_hardcoded_secret(element, code_file=code_file)
                for element in _collection_elements(value, code_file)
            )
        # Unquoted: the value ends at the first separator. A trailing quote closes
        # the string this value was embedded in (-H "Authorization: Bearer TOKEN").
        value = UNQUOTED_VALUE_SPLIT_RE.split(value)[0]
        value = TRAILING_QUOTES_RE.sub("", value)

    value = value.strip()

    if len(value) < 4:
        return False
    # An expression fragment, not a literal.
    if VALUE_FRAGMENT_START_RE.match(value):
        return False
    # Interpolations / template placeholders are references, not literals:
    # ${...}, {{...}}, %(...)s, <%...%>, #{...}, and single-brace {ident} used by
    # Python f-strings and C# interpolated strings (e.g. `Bearer {token}`).
    if INTERPOLATION_RE.search(value):
        return False
    if looks_like_route_template(value):
        return False

    if not quoted:
        # Unquoted expressions: shell vars, member access, function calls, env lookups.
        if value.startswith("$"):
            return False
        if "." in value or "(" in value:
            return False
        if VALUE_REFERENCE_ROOT_RE.match(value):
            return False
        # In source code, an unquoted bare identifier (user.password = hashed) is a
        # variable reference, not a literal. In config/env/YAML files an unquoted
        # bare word IS the literal value, so only exempt this for code files.
        if code_file and re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", value):
            return False

    # Env-name-like placeholders (DB_PASSWORD) and common dummy values.
    if ENV_NAME_PLACEHOLDER_RE.match(value):
        return False
    if VALUE_PLACEHOLDER_RE.match(value):
        return False
    if echoes_its_key(value, key_context):
        return False
    if value in FETCH_CREDENTIALS_MODES and FETCH_CREDENTIALS_KEY_RE.search(key_context):
        return False
    if value in ID_TOKEN_PERMISSIONS and ID_TOKEN_PERMISSION_KEY_RE.search(key_context):
        return False
    if ANGLE_PLACEHOLDER_RE.match(value) or value == "...":
        return False

    return True


def _value_context(line: str, start: int) -> str:
    """The part of the line a value is judged on; a longer string literal stays whole."""
    end = start + VALUE_CONTEXT_LENGTH
    if line[start] in "\"'`":
        end = max(end, line.find(line[start], start + 1) + 1)
    return line[start:end]


def has_hardcoded_credential(line: str, code_file: bool = False, prose_file: bool = False) -> bool:
    """Judge every credential keyword on the line, not only the first."""
    return any(
        looks_like_hardcoded_secret(
            _value_context(line, match.end()),
            code_file=code_file,
            key_context=line[max(0, match.start() - KEY_CONTEXT_LENGTH) : match.end()],
            prose_file=prose_file,
        )
        for match in GENERIC_KEYWORD_RE.finditer(line)
    )


def has_url_credentials(line: str) -> bool:
    """Does a URL on the line carry a real password, not a variable or placeholder?"""
    return any(
        not URL_PASSWORD_REFERENCE_RE.fullmatch(password)
        and not VALUE_PLACEHOLDER_RE.match(password)
        for password in URL_CREDENTIALS_RE.findall(line)
    )


def is_code_file(file_path: str) -> bool:
    name = _basename(file_path).lower()
    dot = name.rfind(".")
    if dot <= 0:
        return False
    return name[dot + 1 :] in CODE_EXTENSIONS


def is_env_template(file_path: str) -> bool:
    """True for env template files meant to be committed with placeholder values."""
    name = _basename(file_path).lower()
    if not name.startswith(".env."):
        return False
    return name[len(".env.") :] in ALLOWED_ENV_SUFFIXES


def match_filename_rule(file_path: str) -> Optional[Rule]:
    """Match a path against the "never commit this file" rules."""
    name = _basename(file_path).lower()

    # Environment files, except obvious templates (.env.example, .env.sample, ...).
    if name == ".env":
        return Rule("secret-file-env", ".env file (may contain secrets)", _NEVER_RE)
    if name.startswith(".env."):
        if name[len(".env.") :] not in ALLOWED_ENV_SUFFIXES:
            return Rule("secret-file-env", "environment file (may contain secrets)", _NEVER_RE)

    if name in SECRET_FILE_NAMES:
        return Rule("secret-file", "credential/private-key file", _NEVER_RE)

    if any(name.endswith(extension) for extension in SECRET_FILE_EXTENSIONS):
        return Rule("secret-file", "keystore/credential file", _NEVER_RE)

    return None


#: Filename rules carry no line regex; this placeholder keeps :class:`Rule` uniform.
_NEVER_RE = re.compile(r"(?!)")


# ---------------------------------------------------------------------------
# Entropy
# ---------------------------------------------------------------------------
def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    frequencies: Dict[str, int] = {}
    for char in text:
        frequencies[char] = frequencies.get(char, 0) + 1

    entropy = 0.0
    length = len(text)
    for count in frequencies.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def _is_path_segment(segment: str) -> bool:
    if not PATH_SEGMENT_RE.match(segment):
        return False
    digits = len(DIGIT_RE.findall(segment))
    return (
        digits <= PATH_SEGMENT_MAX_DIGITS or digits / len(segment) <= PATH_SEGMENT_MAX_DIGIT_RATIO
    )


def _looks_like_name_segment(segment: str) -> bool:
    """A segment that reads as a name, not random base64.

    It must be identifier-shaped with few digits; then a short segment (src, api,
    v2, js) can never be a meaningful secret, a SCREAMING_SNAKE_CASE word
    (BACKEND_DIR) is a clean const/env name, and any longer segment must be
    vowel-rich like a real word. Random base64 segments are long, ~19% vowels,
    and mixed-case, so they fail every branch.
    """
    if not _is_path_segment(segment):
        return False
    if len(segment) < NAME_SEGMENT_MIN_CHECK_LENGTH:
        return True
    if SCREAMING_SNAKE_RE.match(segment):
        return True
    letters = NON_LETTER_RE.sub("", segment)
    return bool(letters) and _ratio_of(letters, VOWEL_RE) >= IDENTIFIER_MIN_VOWEL_RATIO


def _looks_like_path(token: str) -> bool:
    """Is this token an import/file path rather than one opaque blob?

    ``/`` belongs in ENTROPY_TOKEN_RE because base64 secrets use it - but that
    also makes an entire import path one token, and the concatenation scores far
    above the bare name. So a path is scored per segment instead of whole.

    The gate is the load-bearing part. Splitting *every* token on ``/`` costs
    real detection, because standard base64 uses ``/`` as an alphabet character:
    over random 40-char AWS secret access keys, unconditional splitting drops
    detection to ~86%. Requiring identifier-shaped segments holds that at ~99.8%,
    since random base64 segments carry ~25% digits and are mixed-case.

    Deliberately splits on ``/`` only. ``-`` and ``_`` are the base64url
    alphabet, so splitting on them too would cut detection of a token embedded in
    a URL path (e.g. ``/auth/reset/<base64url>``) from 100% to ~95%.
    """
    if "/" not in token:
        return False
    segments = [segment for segment in token.split("/") if segment]
    if len(segments) < 2:
        return False
    return all(_looks_like_name_segment(segment) for segment in segments)


def entropy_candidates(token: str) -> List[str]:
    """The strings actually scored for one matched token."""
    if _looks_like_path(token):
        return [segment for segment in token.split("/") if segment]
    return [token]


def looks_like_identifier(token: str) -> bool:
    """A plain identifier (camelCase / PascalCase / snake_case), not a secret.

    Identifier characters only - no base64/base64url symbols (+ / = -) - with few
    digits and a vowel-rich body. English-word names like
    ``buildBookingMatchWhereClause`` clear 4.2 bits of entropy but are ~40%
    vowels; random base64/hex secrets are ~16% vowels and digit-heavy, so they
    fail the vowel or the digit gate.
    """
    if not IDENTIFIER_RE.match(token):
        return False
    digits = len(DIGIT_RE.findall(token))
    few_digits = (
        digits <= PATH_SEGMENT_MAX_DIGITS or digits / len(token) <= PATH_SEGMENT_MAX_DIGIT_RATIO
    )
    vowels = len(VOWEL_RE.findall(token))
    return few_digits and vowels / len(token) >= IDENTIFIER_MIN_VOWEL_RATIO


def _reads_as_word(chunk: str) -> bool:
    letters = NON_LETTER_RE.sub("", chunk)
    runs = WORD_RUN_RE.findall(chunk)
    if len(chunk) < NAME_SEGMENT_MIN_CHECK_LENGTH:
        return len(chunk) >= len(runs) * SHORT_PART_MIN_RUN_LENGTH
    return (
        len(chunk) >= len(runs) * WORD_MIN_RUN_LENGTH
        and _ratio_of(letters, WORD_VOWEL_RE) >= WORD_MIN_VOWEL_RATIO
        and not SCATTERED_DIGITS_RE.search(chunk)
        and not any(NOT_A_WORD_RE.search(run) for run in runs)
    )


def reads_as_words(text: str) -> bool:
    """Names joined by punctuation: ``model_version=MODEL_VERSION``, a URL, a file name.

    The text must read as words as a whole, and so must every chunk long enough
    to be a secret - otherwise a long readable prefix would launder a random
    string behind it.
    """
    if "+" in text:
        return False  # base64, never part of a name
    chunks = [
        chunk
        for chunk in WORD_SEPARATOR_RE.split(text)
        if chunk and not (chunk.isdigit() and len(chunk) <= NUMBER_MAX_LENGTH)
    ]
    joined = "".join(chunks)
    runs = sum(len(WORD_RUN_RE.findall(chunk)) for chunk in chunks)
    return (
        bool(chunks)
        and len(joined) >= runs * NAME_MIN_RUN_LENGTH
        and _ratio_of(joined, DIGIT_RE) <= NAME_MAX_DIGIT_RATIO
        and all(_reads_as_word(chunk) for chunk in chunks if len(chunk) >= SHORT_PART_MIN_LENGTH)
    )


def has_high_entropy_token(line: str) -> bool:
    for token in ENTROPY_TOKEN_RE.findall(line):
        if token.startswith(IMAGE_BASE64_PREFIXES):
            continue
        for candidate in entropy_candidates(token):
            if len(candidate) < ENTROPY_MIN_LENGTH:
                continue
            if looks_like_identifier(candidate):
                continue  # natural identifier name, not a secret
            if reads_as_words(candidate):
                continue  # several names joined together, not a secret
            if shannon_entropy(candidate) >= ENTROPY_THRESHOLD:
                return True
    return False


def looks_binary(content: str) -> bool:
    sample = content[:8000]
    if not sample:
        return False
    control = 0
    for char in sample:
        code = ord(char)
        if code == 0:
            return True
        if code < 9 or (13 < code < 32):
            control += 1
    return control / len(sample) > 0.3


# ---------------------------------------------------------------------------
# Allowlist: a .gforgeignore (or .gitleaksignore) file whose non-comment lines
# are path regexes (falling back to substrings), plus inline `gforge:allow`.
# ---------------------------------------------------------------------------
def parse_allowlist(text: Optional[str]) -> List[AllowlistMatcher]:
    if not text:
        return []

    matchers: List[AllowlistMatcher] = []
    for raw_line in LINE_SPLIT_RE.split(text):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            pattern = re.compile(line)
        except re.error:
            # Not a valid regex: treat as a literal path substring.
            matchers.append(_substring_matcher(line))
        else:
            matchers.append(_regex_matcher(pattern))
    return matchers


def _regex_matcher(pattern: Pattern[str]) -> AllowlistMatcher:
    def matches(value: str) -> bool:
        return pattern.search(value) is not None

    return matches


def _substring_matcher(needle: str) -> AllowlistMatcher:
    def matches(value: str) -> bool:
        return needle in value

    return matches


def is_path_allowlisted(file_path: str, allowlist: Sequence[AllowlistMatcher]) -> bool:
    return any(matcher(file_path) for matcher in allowlist)


# ---------------------------------------------------------------------------
# Core text scanner
# ---------------------------------------------------------------------------
def scan_text(
    file_path: str,
    content: str,
    entropy: bool = True,
    generic: bool = True,
) -> List[Finding]:
    """Scan one file's text, returning findings that never carry the value."""
    findings: List[Finding] = []
    name = _basename(file_path).lower()
    skip_entropy = (
        not entropy
        or name in LOCKFILE_NAMES
        or name.endswith((".min.js", ".min.css", ".map"))
        or looks_binary(content)
    )

    code_file = is_code_file(file_path)
    prose_file = name.endswith(PROSE_EXTENSIONS)
    # Twilio auth tokens are bare 32-hex strings (no prefix), indistinguishable
    # from an MD5 on their own. Only treat a 32-hex string as a token when the
    # file also carries Twilio context (an AC.../SK... SID or the word "twilio").
    twilio_context = bool(TWILIO_CONTEXT_RE.search(content) or TWILIO_SID_RE.search(content))

    for index, line in enumerate(LINE_SPLIT_RE.split(content)):
        if INLINE_ALLOW_RE.search(line):
            continue
        line_number = index + 1

        for rule in PROVIDER_RULES:
            if rule.regex.search(line):
                findings.append(Finding(file_path, line_number, rule.id, rule.description))

        if has_url_credentials(line):
            findings.append(
                Finding(file_path, line_number, "basic-auth-url", "Credentials embedded in URL")
            )

        if twilio_context and TWILIO_BARE_TOKEN_RE.search(line):
            findings.append(
                Finding(
                    file_path,
                    line_number,
                    "twilio-auth-token",
                    "possible Twilio auth token (32-hex value in a Twilio context)",
                )
            )

        if generic and has_hardcoded_credential(line, code_file, prose_file):
            findings.append(
                Finding(file_path, line_number, GENERIC_SECRET_RULE_ID, GENERIC_SECRET_DESCRIPTION)
            )

        # One entropy finding per line is enough.
        if not skip_entropy and has_high_entropy_token(line):
            findings.append(
                Finding(
                    file_path,
                    line_number,
                    "high-entropy-string",
                    "high-entropy string with no recognizable name",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Git integration
# ---------------------------------------------------------------------------
def _git(args: List[str]) -> bytes:
    """Run git, capturing stdout and silencing stderr.

    Expected failures (e.g. ``git show`` for a path that is not staged) must not
    spew "fatal:" noise on every commit.
    """
    completed = subprocess.run(
        ["git", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        check=True,
    )
    return completed.stdout


def staged_files() -> List[str]:
    # -z emits raw NUL-delimited paths (no quoting), so core.quotePath is irrelevant.
    out = _git(["diff", "--cached", "-z", "--name-only", "--diff-filter=ACMR"])
    return [part for part in out.decode("utf-8", "replace").split("\0") if part]


def decode_blob(buf: Optional[bytes]) -> str:
    """Decode a git blob to text, honoring BOMs and BOM-less UTF-16.

    UTF-16 is common on Windows (files written by PowerShell's ``>``/Out-File).
    Without this a UTF-16 secret reads as interleaved NUL bytes and no rule
    matches. Falls back to latin-1 so binary content is still scanned
    byte-for-byte rather than raising.
    """
    if not buf:
        return ""

    if buf[:2] == b"\xff\xfe":
        return buf[2:].decode("utf-16-le", "replace")
    if buf[:2] == b"\xfe\xff":
        return buf[2:].decode("utf-16-be", "replace")
    if buf[:3] == b"\xef\xbb\xbf":
        return buf[3:].decode("utf-8", "replace")

    # BOM-less UTF-16LE heuristic: many NULs in the odd byte positions.
    sample = buf[: min(len(buf), 1024)]
    if len(sample) >= 4:
        odd = sample[1::2]
        if odd and odd.count(0) / len(odd) > 0.7:
            return buf.decode("utf-16-le", "replace")

    try:
        return buf.decode("utf-8")
    except UnicodeDecodeError:
        return buf.decode("latin-1")


def staged_content(file_path: str) -> Optional[str]:
    try:
        return decode_blob(_git(["show", f":{file_path}"]))
    except (subprocess.CalledProcessError, OSError):
        return None  # submodule/gitlink or unreadable; nothing to scan


def _repository_root() -> Optional[str]:
    try:
        return _git(["rev-parse", "--show-toplevel"]).decode("utf-8", "replace").strip()
    except (subprocess.CalledProcessError, OSError):
        return None


def _staged_or_working_file(root: str, rel_path: str) -> Optional[str]:
    """Prefer the staged version of a file, fall back to the working tree."""
    staged = staged_content(rel_path)
    if staged is not None:
        return staged
    try:
        return (Path(root) / rel_path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def load_allowlist() -> List[AllowlistMatcher]:
    root = _repository_root()
    if root is None:
        return []

    patterns: List[AllowlistMatcher] = []
    for file_name in (".gforgeignore", ".gitleaksignore"):
        content = _staged_or_working_file(root, file_name)
        if content:
            patterns.extend(parse_allowlist(content))
    return patterns


# ---------------------------------------------------------------------------
# .env cross-reference: the highest-precision signal. Collect the actual secret
# VALUES from the repo's (git-ignored) .env files, then flag any staged file that
# hardcodes one of those values verbatim - the classic "copied the token out of
# .env into the code" leak. Values are never printed.
# ---------------------------------------------------------------------------
DOTENV_FILES = (
    ".env",
    ".env.local",
    ".env.development",
    ".env.production",
    ".env.staging",
    ".env.test",
    ".env.development.local",
    ".env.production.local",
)
DOTENV_KEY_IS_SECRET_RE = re.compile(
    r"(pass|pwd|secret|token|key|auth|cred|api|private|access|signature|salt|(?:^|_)pw(?:_|$))",
    re.IGNORECASE,
)
# A URL with no user info, query or fragment: public if its host and path are words.
DOTENV_PLAIN_URL_RE = re.compile(r"^[a-z][a-z0-9+.-]*://([^\s@?#]+)$", re.IGNORECASE)
# Names joined by punctuation: smtp.office365.com, openai/gpt-oss-20b.
DOTENV_NAME_RE = re.compile(r"^[A-Za-z0-9]+(?:[./:_-]+[A-Za-z0-9]+)+$")
DOTENV_WHOLE_WORD_MAX_LENGTH = 12
DOTENV_VALUE_STOPLIST_RE = re.compile(
    r"^(true|false|null|none|undefined|localhost|127\.0\.0\.1|0\.0\.0\.0|development"
    r"|production|staging|test|changeme|example|placeholder|your[_-].*|xxx+)$",
    re.IGNORECASE,
)
DOTENV_ASSIGNMENT_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
DOTENV_INLINE_COMMENT_RE = re.compile(r"\s+#")


def looks_like_dotenv_secret(key: str, value: str) -> bool:
    if len(value) < 6:
        return False
    if DOTENV_VALUE_STOPLIST_RE.match(value):
        return False
    if value.isdigit():
        return False  # ports, ids
    url = DOTENV_PLAIN_URL_RE.match(value)
    if url and reads_as_words(url.group(1)):
        return False
    if DOTENV_KEY_IS_SECRET_RE.search(key):
        return True
    if DOTENV_NAME_RE.match(value) and reads_as_words(value):
        return False  # a host, model or file name
    # Otherwise only treat long, random-looking values as secrets.
    return (
        len(value) >= 12
        and any(char.isalpha() for char in value)
        and any(char.isdigit() for char in value)
    )


def load_dotenv_secrets() -> List[str]:
    root = _repository_root()
    if root is None:
        return []

    secrets: List[str] = []
    seen = set()
    for file_name in DOTENV_FILES:
        try:
            text = decode_blob((Path(root) / file_name).read_bytes())
        except OSError:
            continue

        for line in LINE_SPLIT_RE.split(text):
            match = DOTENV_ASSIGNMENT_RE.match(line)
            if not match:
                continue
            value = match.group(2).strip()
            quote = value[0] if value else ""
            if quote in ('"', "'", "`") and len(value) > 1 and value.endswith(quote):
                value = value[1:-1]
            else:
                value = DOTENV_INLINE_COMMENT_RE.split(value)[0].strip()

            if looks_like_dotenv_secret(match.group(1), value) and value not in seen:
                seen.add(value)
                secrets.append(value)
    return secrets


def _dotenv_secret_pattern(secret: str) -> str:
    """A short word-like value ("postgres") must match as a whole word, or it would
    be found inside others ("postgresql"). A long or random one cannot occur by
    accident. ``\\n``, ``%3D`` and ``mysql -p`` may still come right before it."""
    escaped = re.escape(secret)
    if len(secret) < DOTENV_WHOLE_WORD_MAX_LENGTH and (secret.isalpha() or reads_as_words(secret)):
        start = r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2})|(?<=-p))"
        return rf"{start}{escaped}(?![A-Za-z0-9])"
    return escaped


def dotenv_secret_lines(content: str, secrets: Sequence[str]) -> List[int]:
    """Lines holding a ``.env`` value, except those marked with an inline allow."""
    if not secrets:
        return []
    pattern = re.compile("|".join(_dotenv_secret_pattern(secret) for secret in secrets))
    return [
        index + 1
        for index, line in enumerate(LINE_SPLIT_RE.split(content))
        if pattern.search(line) and not INLINE_ALLOW_RE.search(line)
    ]


# ---------------------------------------------------------------------------
# Optional turbo layer: if the gitleaks binary is installed, run it over the
# staged changes and merge its verdict. Uses --redact so no secret is printed.
# ---------------------------------------------------------------------------
def run_gitleaks() -> GitleaksResult:
    try:
        subprocess.run(
            ["gitleaks", "version"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return GitleaksResult(available=False, leaks=False)

    try:
        subprocess.run(
            ["gitleaks", "protect", "--staged", "--redact", "--no-banner"],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            check=True,
        )
        return GitleaksResult(available=True, leaks=False)
    except subprocess.CalledProcessError as error:
        if error.returncode == 1:
            return GitleaksResult(available=True, leaks=True)
        # Unsupported subcommand on a newer/older gitleaks, or another error: do
        # not block on gitleaks itself; the native engine still ran.
        return GitleaksResult(available=True, leaks=False, errored=True)
    except OSError:  # pragma: no cover - the version probe already succeeded
        return GitleaksResult(available=True, leaks=False, errored=True)


def scan_staged(
    allowlist: Optional[Sequence[AllowlistMatcher]] = None,
    files: Optional[Sequence[str]] = None,
    dotenv_secrets: Optional[Sequence[str]] = None,
    read: Optional[FileReader] = None,
    use_gitleaks: bool = True,
) -> ScanResult:
    """Scan the staged changes. Every input is injectable for testing."""
    allowlist = load_allowlist() if allowlist is None else allowlist
    files = staged_files() if files is None else files
    dotenv_secrets = load_dotenv_secrets() if dotenv_secrets is None else dotenv_secrets

    findings: List[Finding] = []

    for file_path in files:
        if is_path_allowlisted(file_path, allowlist):
            continue

        file_rule = match_filename_rule(file_path)
        if file_rule:
            findings.append(Finding(file_path, 0, file_rule.id, file_rule.description))

        content = read(file_path) if read is not None else staged_content(file_path)
        if content is None:
            continue

        # Highest-precision check: a real secret value from .env hardcoded here.
        for line_number in dotenv_secret_lines(content, dotenv_secrets):
            findings.append(
                Finding(
                    file_path,
                    line_number,
                    "hardcoded-dotenv-secret",
                    "a secret value from a .env file is hardcoded here",
                )
            )

        # Env templates are meant to hold placeholder values, so skip the generic
        # keyword and entropy rules for them, but still catch a real provider token.
        if is_env_template(file_path):
            findings.extend(scan_text(file_path, content, entropy=False, generic=False))
        else:
            findings.extend(scan_text(file_path, content))

    gitleaks = run_gitleaks() if use_gitleaks else GitleaksResult(available=False, leaks=False)
    return ScanResult(findings=findings, gitleaks=gitleaks)


# ---------------------------------------------------------------------------
# Reporting (never prints matched values). Danger-styled when the output is an
# interactive terminal; plain otherwise (pipes, CI, NO_COLOR).
# ---------------------------------------------------------------------------
def _painter(enabled: bool) -> Callable[[str, str], str]:
    def paint(code: str, text: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if enabled else text

    return paint


def color_enabled(stream: object) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    isatty = getattr(stream, "isatty", None)
    try:
        return bool(isatty()) if callable(isatty) else False
    except (OSError, ValueError):  # pragma: no cover - detached stream
        return False


def unicode_enabled(stream: object) -> bool:
    """Can this stream encode the report's glyphs?

    A Windows console or a redirected stream on a cp1252 locale cannot, and an
    unencodable character would crash the scanner - which fails closed and blocks
    the commit with a confusing error. ASCII substitutes are used instead.
    """
    encoding = getattr(stream, "encoding", None) or "ascii"
    try:
        "⚒✗".encode(encoding)
    except (LookupError, UnicodeEncodeError):
        return False
    return True


def format_report(result: ScanResult, color: bool = False, unicode_ok: bool = True) -> str:
    paint = _painter(color)
    hammer = "⚒" if unicode_ok else "!!"
    cross = "✗" if unicode_ok else "x"
    lines = [
        paint("1;97;41", f"  {hammer}  GForge - COMMIT BLOCKED  "),
        paint("1;31", "Potential secrets detected in staged changes:"),
        "",
    ]

    by_file: Dict[str, List[Finding]] = {}
    for finding in result.findings:
        by_file.setdefault(finding.file, []).append(finding)

    for file_path, file_findings in by_file.items():
        lines.append(f"  {paint('1', file_path)}")
        for finding in file_findings:
            where = f"line {finding.line}" if finding.line > 0 else "file"
            lines.append(
                f"    {paint('31', cross)} {paint('33', '[' + finding.rule_id + ']')} "
                f"{finding.description} ({where})"
            )

    if result.gitleaks.leaks:
        lines.append(f"  {paint('33', '(gitleaks also reported findings in the staged changes)')}")

    lines.append("")
    lines.append(paint("2", "No secret values are printed above. To proceed you can:"))
    lines.append(paint("2", "  - remove the secret from the staged change, or"))
    lines.append(paint("2", "  - mark a false positive with an inline `gforge:allow` comment, or"))
    lines.append(paint("2", "  - add a path/pattern to a .gforgeignore file, or"))
    lines.append(paint("2", "  - bypass this one commit with: git commit --no-verify"))
    return "\n".join(lines) + "\n"


def run_pre_commit(write: Optional[Callable[[str], object]] = None) -> int:
    emit: Callable[[str], object] = write if write is not None else sys.stderr.write

    result = scan_staged()
    if result.findings or result.gitleaks.leaks:
        emit(
            format_report(
                result,
                color=color_enabled(sys.stderr),
                unicode_ok=unicode_enabled(sys.stderr),
            )
        )
        return 1
    return 0


# ---------------------------------------------------------------------------
# Update notification (never blocks or delays the commit).
#
# The commit path only READS a cache written by a detached background check, so
# no network happens on the critical path. Once a day the hook fire-and-forgets a
# background refresh of that cache; unless GFORGE_AUTO_UPDATE is disabled, the
# background process also upgrades the package.
# ---------------------------------------------------------------------------
UPDATE_CACHE_TTL_SECONDS = 24 * 60 * 60
REGISTRY_URL = f"https://pypi.org/pypi/{DISTRIBUTION_NAME}/json"
SEMVER_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?(?:[-+.][0-9A-Za-z.-]+)?$")
AUTO_UPDATE_OPT_OUT = frozenset({"0", "false", "off", "no"})


def _update_cache_path() -> Path:
    return Path.home() / ".gforge" / "update-check.json"


_LEADING_INT_RE = re.compile(r"\d+")


def version_is_newer(latest: str, current: str) -> bool:
    """Numeric compare of X.Y.Z (any suffix on a component is ignored)."""

    def parts(value: str) -> List[int]:
        numbers: List[int] = []
        for chunk in str(value).split(".")[:3]:
            match = _LEADING_INT_RE.match(chunk.strip())
            numbers.append(int(match.group()) if match else 0)
        return numbers + [0] * (3 - len(numbers))

    return parts(latest) > parts(current)


def _version_is_baked() -> bool:
    """False while running from the source tree, where the placeholder is intact."""
    return not RUNNING_VERSION.startswith("__")


def maybe_update_notice(write: Callable[[str], object]) -> None:
    """Print a one-line notice if a newer version is cached; refresh once a day.

    Fully best-effort - any failure is swallowed so it can never affect a commit.
    """
    try:
        cache = None
        try:
            with _update_cache_path().open(encoding="utf-8") as handle:
                cache = json.load(handle)
        except (OSError, ValueError):
            cache = None

        if isinstance(cache, dict) and cache.get("latest") and _version_is_baked():
            if version_is_newer(str(cache["latest"]), RUNNING_VERSION):
                write(
                    f"\ngforge: v{cache['latest']} is available "
                    f"(you have v{RUNNING_VERSION}). Run: gforge update\n"
                )

        checked_at = cache.get("checkedAt", 0) if isinstance(cache, dict) else 0
        if not cache or (time.time() - float(checked_at)) > UPDATE_CACHE_TTL_SECONDS:
            _spawn_background_update_check()
    except Exception:
        pass


def _spawn_background_update_check() -> None:
    """Fire and forget a detached version check. Never blocks the commit."""
    args = [sys.executable, str(Path(__file__).resolve()), "__update-check"]
    devnull = subprocess.DEVNULL

    if os.name == "nt":
        # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP: no console window flashes,
        # and the check outlives the commit that started it.
        subprocess.Popen(
            args,
            stdin=devnull,
            stdout=devnull,
            stderr=devnull,
            creationflags=0x00000008 | 0x00000200,
        )
    else:
        subprocess.Popen(
            args,
            stdin=devnull,
            stdout=devnull,
            stderr=devnull,
            start_new_session=True,
        )


def fetch_latest_version(timeout: float = 6.0) -> Optional[str]:
    """Latest published version from PyPI, or ``None`` if offline/unavailable."""
    try:
        request = urllib.request.Request(
            REGISTRY_URL,
            headers={
                "Accept": "application/json",
                "User-Agent": f"{DISTRIBUTION_NAME}/{RUNNING_VERSION}",
            },
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            payload = json.loads(response.read().decode("utf-8"))
    except Exception:
        return None

    version = str(payload.get("info", {}).get("version", ""))
    return version if SEMVER_RE.match(version) else None


def run_update_check() -> None:
    """Background worker: refresh the cache and (unless opted out) upgrade."""
    latest = fetch_latest_version()

    try:
        cache_path = _update_cache_path()
        # This worker is detached, so `gforge uninstall` can land while it is in
        # flight. Recreating the managed directory here would leave a file behind
        # after an uninstall that reported success, so treat a missing directory
        # as "no longer installed" and write nothing.
        if not cache_path.parent.is_dir():
            return
        # Always stamp checkedAt so a failed check still waits a day before retrying.
        with cache_path.open("w", encoding="utf-8") as handle:
            json.dump({"checkedAt": time.time(), "latest": latest}, handle)
            handle.write("\n")
    except OSError:
        pass

    opt_out = os.environ.get("GFORGE_AUTO_UPDATE", "").lower() in AUTO_UPDATE_OPT_OUT
    if not latest or opt_out or not _version_is_baked():
        return
    if not version_is_newer(latest, RUNNING_VERSION):
        return
    if not _running_interpreter_has_gforge():
        # This interpreter is not the one GForge is installed into (the shim fell
        # back to PATH); upgrading here would install into the wrong environment.
        return

    try:
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--upgrade",
                "--disable-pip-version-check",
                DISTRIBUTION_NAME,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass  # the notice will still prompt a manual `gforge update`


def _running_interpreter_has_gforge() -> bool:
    try:
        import importlib.util

        return importlib.util.find_spec(PACKAGE_NAME) is not None
    except Exception:
        return False


def main(argv: Optional[Sequence[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    if argv and argv[0] == "__update-check":
        run_update_check()
        return 0

    try:
        code = run_pre_commit()
        maybe_update_notice(sys.stderr.write)
        return code
    except Exception as error:
        # Fail closed: if the scanner cannot run, block rather than risk a leak.
        sys.stderr.write(
            f"GForge: secret scan could not complete, blocking commit for safety.\n{error}\n"
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
