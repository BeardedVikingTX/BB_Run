"""
BB_Run — lib/normalize.py
Valhalla Security Labs

Canonicalization, wildcard handling, and dedupe helpers. Every stage
that touches a domain, URL, or host list goes through here.

Design rules:
  1. One function does one thing. No "normalize_url_and_strip_trailing_slash
     _and_fix_scheme" mega-functions.
  2. Every function is idempotent: normalize(normalize(x)) == normalize(x).
  3. Every function is pure: no I/O, no logging, no side effects.
  4. Canonical form is *stable*: once normalized, the value never changes
     on a second pass.
  5. Wildcard semantics are explicit — never guess.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse, urlunparse, urlsplit, urlunsplit

# -----------------------------------------------------------------------------
# Domain normalization
# -----------------------------------------------------------------------------

# A hostname is valid if it's labels separated by dots, each label 1-63 chars,
# alphanumeric + hyphen, not starting or ending with hyphen. We're not trying
# to be a full RFC 1035 validator — just enough to reject obvious garbage
# while letting real wildcards and underscore-bearing hosts through.
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9\-_]{0,61}[a-z0-9])?$", re.IGNORECASE)


def normalize_domain(domain: str) -> str:
    """
    Canonical domain form:
      - lowercase
      - strip scheme (http://, https://, etc.)
      - strip port (keep? NO — domain canonical form is host only)
      - strip path, query, fragment
      - strip trailing dot
      - strip leading/trailing whitespace

    Preserves wildcard prefix "*." if present.

    Examples:
      "HTTPS://Example.COM.:443/foo"  -> "example.com"
      "*.Admin.Example.com."          -> "*.admin.example.com"
      "  foo.bar  "                   -> "foo.bar"
    """
    if domain is None:
        return ""
    s = str(domain).strip().lower()
    if not s:
        return ""

    # Preserve wildcard marker through all subsequent steps
    wildcard = False
    if s.startswith("*."):
        wildcard = True
        s = s[2:]

    # Strip scheme if present
    if "://" in s:
        s = s.split("://", 1)[1]

    # Strip path, query, fragment
    for sep in ("/", "?", "#"):
        if sep in s:
            s = s.split(sep, 1)[0]

    # Strip port
    if ":" in s and not s.count(":") >= 2:  # don't nuke IPv6
        s = s.split(":", 1)[0]

    # Strip trailing dots (and any accidental leading dots)
    s = s.strip(".")

    if not s:
        return ""

    return ("*." + s) if wildcard else s


def is_wildcard(domain: str) -> bool:
    """True if the domain is in wildcard form ('*.example.com')."""
    return normalize_domain(domain).startswith("*.")


def wildcard_base(domain: str) -> str:
    """'*.example.com' -> 'example.com'. Non-wildcards pass through normalized."""
    d = normalize_domain(domain)
    return d[2:] if d.startswith("*.") else d


def is_valid_domain(domain: str) -> bool:
    """
    Loose sanity check: at least one dot, all labels match the label regex,
    total length <= 253, no empty labels. Wildcard prefix is ignored for
    validation (so '*.example.com' validates if 'example.com' does).

    Returns False for IPs (those aren't domains — use is_ip separately).
    """
    d = normalize_domain(domain)
    if not d:
        return False
    if d.startswith("*."):
        d = d[2:]
    if len(d) > 253 or "." not in d:
        return False
    # Reject bare IPs — they're not hostnames in our model
    if is_ip(d):
        return False
    labels = d.split(".")
    return all(_LABEL_RE.match(label) for label in labels if label)


# -----------------------------------------------------------------------------
# URL normalization
# -----------------------------------------------------------------------------

def normalize_url(url: str, default_scheme: str = "https") -> str:
    """
    Canonical URL form used throughout the pipeline.

    Rules:
      - scheme: lowercased; if missing, default_scheme is prepended
      - host: lowercased, trailing dot stripped
      - port: kept if non-default for the scheme (80 for http, 443 for https)
      - path: kept as-is (case-sensitive — paths ARE case-sensitive);
              empty path becomes "/"
      - query: kept as-is (order preserved — query params can be order-sensitive)
      - fragment: STRIPPED (never sent to server, never useful for recon)

    Examples:
      "https://Example.COM"           -> "https://example.com/"
      "example.com/foo"               -> "https://example.com/foo"
      "http://example.com:80/"        -> "http://example.com/"
      "https://example.com:443/foo"   -> "https://example.com/foo"
      "https://example.com:8443/x"    -> "https://example.com:8443/x"
      "https://example.com/a?b=1#frag"-> "https://example.com/a?b=1"
    """
    if not url:
        return ""

    s = str(url).strip()
    if not s:
        return ""

    if "://" not in s:
        s = f"{default_scheme}://{s}"

    try:
        p = urlsplit(s)
    except ValueError:
        # Malformed URL — return best-effort lowercase
        return s.lower()

    scheme = p.scheme.lower()
    host = (p.hostname or "").lower().rstrip(".")

    # Port: drop if default for scheme
    port = p.port
    if port is not None:
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            port = None

    # Rebuild netloc (strip userinfo — never useful for recon)
    netloc = host
    if port is not None:
        netloc = f"{host}:{port}"

    # Path: empty -> "/", preserve case
    path = p.path or "/"

    # Query: preserve verbatim; empty string if none
    query = p.query

    # Fragment: discard
    return urlunsplit((scheme, netloc, path, query, ""))


def url_host(url: str) -> str:
    """Extract normalized hostname from a URL. '' if unparseable."""
    try:
        return (urlparse(normalize_url(url)).hostname or "").rstrip(".")
    except ValueError:
        return ""


def url_scheme(url: str) -> str:
    """Return 'http' | 'https' | '' for a URL."""
    try:
        return urlparse(normalize_url(url)).scheme.lower()
    except ValueError:
        return ""


def url_port(url: str) -> int | None:
    """Return explicit port or None (default ports are None)."""
    try:
        return urlparse(normalize_url(url)).port
    except ValueError:
        return None


def url_path(url: str) -> str:
    """Return path component ('/' for empty)."""
    try:
        return urlparse(normalize_url(url)).path or "/"
    except ValueError:
        return "/"


def url_without_query(url: str) -> str:
    """Strip query string, keep scheme+host+port+path."""
    try:
        p = urlsplit(normalize_url(url))
        return urlunsplit((p.scheme, p.netloc, p.path or "/", "", ""))
    except ValueError:
        return normalize_url(url)


# -----------------------------------------------------------------------------
# IP detection
# -----------------------------------------------------------------------------

def is_ip(value: str) -> bool:
    """True if value is a bare IPv4 or IPv6 address. Uses stdlib for accuracy."""
    import ipaddress
    if not value:
        return False
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


# -----------------------------------------------------------------------------
# Dedupe helpers
# -----------------------------------------------------------------------------

def dedupe_preserve_order(items) -> list:
    """
    Remove duplicates while preserving first-seen order.
    Fast (O(n)) and stable. Works on any hashable type.
    """
    seen: set = set()
    out: list = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def dedupe_urls(urls) -> list[str]:
    """Normalize, then dedupe URLs in first-seen order."""
    normalized = [normalize_url(u) for u in urls if u]
    return dedupe_preserve_order(normalized)


def dedupe_hosts(hosts) -> list[str]:
    """Normalize, then dedupe hostnames in first-seen order."""
    normalized = [normalize_domain(h) for h in hosts if h]
    return dedupe_preserve_order([h for h in normalized if h])


# -----------------------------------------------------------------------------
# Wildcard expansion helpers
# -----------------------------------------------------------------------------

def split_scope_entries(lines) -> tuple[list[str], list[str]]:
    """
    Given raw lines from domains.txt, return (wildcards, non_wildcards).
    Both lists are normalized and deduped, preserving first-seen order.
    Blank lines and '#' comments are skipped.

    Wildcards stay in wildcard form ('*.example.com') — expansion happens
    in stage 1, not here.
    """
    wildcards: list[str] = []
    regular: list[str] = []
    for line in lines:
        s = str(line).strip()
        if not s or s.startswith("#"):
            continue
        n = normalize_domain(s)
        if not n:
            continue
        if n.startswith("*."):
            wildcards.append(n)
        else:
            regular.append(n)
    return dedupe_preserve_order(wildcards), dedupe_preserve_order(regular)


# -----------------------------------------------------------------------------
# Host-list filtering (used by stages after safety checks)
# -----------------------------------------------------------------------------

def filter_valid_hosts(hosts) -> list[str]:
    """Drop anything that isn't a valid domain (or wildcard of one)."""
    out = []
    for h in hosts:
        n = normalize_domain(h)
        if n and is_valid_domain(n):
            out.append(n)
    return dedupe_preserve_order(out)


def host_from_url(url: str) -> str:
    """Convenience alias — url -> host. Returns '' on failure."""
    return url_host(url)


def url_from_host(host: str, scheme: str = "https") -> str:
    """host -> root URL. 'foo.com' -> 'https://foo.com/'."""
    h = normalize_domain(host)
    if not h:
        return ""
    return normalize_url(f"{scheme}://{h}/")
