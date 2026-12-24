"""
Heuristics about the VALUE next to a secret-looking name, shared by the two secret detectors:
the per-line regex scan (defensive.config_manager) and the AST rules (quality.static_checker).

Both detectors find a credential-like name ('HASS_TOKEN', 'api_key') and then have to decide
whether the string beside it is a credential. These helpers answer two questions that the name
alone cannot: is the value prose (a description, a setting) rather than key material, and was a
provider-shaped token in a test typed by hand.
"""
import re
from collections import Counter
from typing import Optional

# A passphrase is several words by design ("correct horse battery staple"), so the prose
# heuristic never clears a password-like name.
_PASSWORD_WORDS = ("password", "passwd", "passphrase")
# The words of an identifier in snake_case, kebab-case, camelCase or UPPER_CASE:
# 'smtpPass' -> smtp, Pass; 'DB_PASS' -> DB, PASS; 'XMLPass' -> XML, Pass.
_NAME_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")


def _names_a_password(name: str) -> bool:
    """
    'DB_PASSWORD', 'passwd', 'smtpPass', 'db-pass'. 'pass' must be a word of its own:
    PASSPORT_TOKEN, BYPASS_TOKEN or COMPASS_API_KEY name no password.
    """
    low = name.lower()
    return any(word in low for word in _PASSWORD_WORDS) or any(
        word.lower() == "pass" for word in _NAME_WORD_RE.findall(name))

# A word that could be key material inside a value with spaces: 'Bearer eyJhbGciOi...' is a
# credential even though it has a space. Long and mixing letters with digits, like base64 or hex.
_TOKEN_WORD_MIN = 16


def is_token_like(word: str) -> bool:
    """Long and mixing letters with digits, like base64 or hex key material."""
    return (len(word) >= _TOKEN_WORD_MIN
            and any(c.isdigit() for c in word) and any(c.isalpha() for c in word))


# 'postgres', 'my-app', 'Development': words in one case, joined as in an identifier.
_ORDINARY_NAME_RE = re.compile(
    r"(?:[a-z]{1,12}|[A-Z]{1,12}|[A-Z][a-z]{1,11})(?:[-_.](?:[a-z]{1,12}|[A-Z]{1,12}|[A-Z][a-z]{1,11}))*")


def is_ordinary_name(value: str) -> bool:
    """
    A value that is also an everyday name, such as the password 'postgres'. Finding it somewhere
    else ('image: postgres:15') does not mean that the credential is there.
    """
    return bool(_ORDINARY_NAME_RE.fullmatch(value))


_KEY_HEADER = "-----BEGIN"
_KEY_LINE_RE = re.compile(r"[A-Za-z0-9+/=]{16,}")


def distinctive_part(secret: str) -> Optional[str]:
    """
    What to look for to find a secret in other files, where it may be laid out differently: a
    line of the body of a private key, the longest line of any other text, or the value itself.
    None when a private key has no body.
    """
    if _KEY_HEADER in secret:
        # On one line in JSON, with its line breaks escaped. All the keys of a type can start
        # with the same line; the second one is different in each.
        body = _KEY_LINE_RE.findall(secret.split(_KEY_HEADER, 1)[1].replace("\\n", "\n"))
        return body[1] if len(body) > 1 else body[0] if body else None
    lines = secret.strip().splitlines()
    return max(lines, key=len).strip() if lines else None


# 'Basic dXNlcjpwYXNz', 'Bearer abc.def.ghi': an HTTP Authorization value, a credential however
# short its key part. The key part must be token characters, so 'Bearer {token}' does not count.
_AUTH_SCHEME_VALUE_RE = re.compile(r"(?i)^\s*(?:basic|bearer|digest)\s+[A-Za-z0-9._~+/=-]{8,}\s*$")

# Marks of text written for people: brackets, punctuation inside the text, or a dash or slash
# between words ("Home Assistant (smart home)", "dev key, do not use", "Voice / Vision").
_PROSE_MARK_RE = re.compile(r"[()\[\]]|[.,;:!?]\s|\s[-/–—]\s")
# A mark at the end only reads as text in a capitalised sentence or label ('Long-lived token.',
# 'Token for the admin panel:'). Alone it is part of a weak passphrase: 'open sesame!',
# 'super secret key.'.
_SENTENCE_RE = re.compile(r"^[A-Z].*[.:?]$")
# Without such marks, only a sentence this long reads as a description: three or four plain
# words ('super secret key', 'this is my secret') are a weak credential, not prose.
_PROSE_MIN_WORDS = 5


def is_auth_credential(value: str) -> bool:
    """An HTTP Authorization value with its credential: a scheme and a token."""
    return bool(_AUTH_SCHEME_VALUE_RE.match(value))


# A URL with no query or fragment (group 1: what comes before the path, group 2: the path), and
# a filesystem path.
_URL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://([^/?#\s]*)([^?#\s]*)$")
_PATH_RE = re.compile(r"^(?:~|\.{1,2})?/\S*$")


def names_a_location(value: str) -> bool:
    """
    True for a URL or a filesystem path that only says where something is, as in
    'TOKEN_URL=https://auth.acme.io/oauth/token' or 'SECRET_KEY_FILE=/run/secrets/key'.
    Not when it carries the credential itself: a user and password before '@', a query
    ('?token=...'), or a path part that looks like key material, as webhook URLs have
    ('https://hooks.acme.io/T0001/Zq8vLr2mXw4kTp9sQ1x').
    """
    value = value.strip()
    url = _URL_RE.match(value)
    if url:
        if "@" in url.group(1):
            return False
        path = url.group(2)
    elif _PATH_RE.match(value):
        path = value
    else:
        return False
    return not any(is_token_like(part) for part in path.split("/"))


def looks_like_prose(value: str, name: str = "") -> bool:
    """
    True when the value is a description rather than a credential.

    API keys, tokens and client secrets are one unbroken string; a weak one may be a few plain
    words ('super secret key', 'open sesame!'). A description has several words and reads like
    text: brackets or punctuation inside it ("Home Assistant (smart home)"), a capitalised
    sentence or label ("Long-lived token."), or a long sentence ("Token from the admin panel").
    A word that looks like key material, or an auth scheme with its token, makes it a
    credential. Password-like names are never cleared: a passphrase has spaces.
    """
    if name and _names_a_password(name):
        return False
    words = value.split()
    if len(words) < 2 or any(is_token_like(w) for w in words) or is_auth_credential(value):
        return False
    return (bool(_PROSE_MARK_RE.search(value) or _SENTENCE_RE.match(value.strip()))
            or len(words) >= _PROSE_MIN_WORDS)


# Below this many letters and digits there is not enough material to judge.
_FABRICATED_MIN = 8
# Share of the characters that must belong to ascending runs, or be one repeated character.
# Deliberately high: skipping a real key is worse than reporting a fake one, so a token is
# cleared only when it is overwhelmingly hand-made ('abc123DEF456ghi789JKL' is 91%; a random
# key rarely reaches 20%).
_FABRICATED_SHARE = 0.75


def looks_fabricated(text: str) -> bool:
    """
    True for a token typed by hand, as tests do to exercise redaction or parsing.

    Hand-made tokens are built from ascending runs ('sk-abc123DEF456ghi789') or one repeated
    character ('xxxxxxxx...'). Random key material almost never contains runs of three, so a
    token made mostly of them was not generated by a provider. Case is ignored, and only
    letters and digits count.
    """
    chars = [c.lower() for c in text if c.isalnum()]
    if len(chars) < _FABRICATED_MIN:
        return False
    if Counter(chars).most_common(1)[0][1] >= _FABRICATED_SHARE * len(chars):
        return True
    in_run = 0
    start = 0
    for end in range(1, len(chars) + 1):
        if end < len(chars) and ord(chars[end]) == ord(chars[end - 1]) + 1:
            continue
        if end - start >= 3:
            in_run += end - start
        start = end
    return in_run >= _FABRICATED_SHARE * len(chars)
