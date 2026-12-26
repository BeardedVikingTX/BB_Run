#!/usr/bin/env python3
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lib.normalize import (
    normalize_domain, is_wildcard, wildcard_base, is_valid_domain,
    normalize_url, url_host, url_scheme, url_port, url_path, url_without_query,
    is_ip, dedupe_preserve_order, dedupe_urls, dedupe_hosts,
    split_scope_entries, filter_valid_hosts, host_from_url, url_from_host,
)

def test_domain_basics():
    assert normalize_domain("HTTPS://Example.COM.:443/foo") == "example.com"
    assert normalize_domain("*.Admin.Example.com.") == "*.admin.example.com"
    assert normalize_domain("  foo.bar  ") == "foo.bar"
    assert normalize_domain("") == ""
    assert normalize_domain(None) == ""
    # idempotent
    for x in ["Example.COM", "*.Foo.bar", "https://x.y/z"]:
        assert normalize_domain(normalize_domain(x)) == normalize_domain(x)
    print("  ok: domain basics")

def test_wildcards():
    assert is_wildcard("*.example.com")
    assert is_wildcard("*.Admin.Example.COM")
    assert not is_wildcard("example.com")
    assert wildcard_base("*.example.com") == "example.com"
    assert wildcard_base("example.com") == "example.com"
    assert is_valid_domain("*.example.com")
    assert is_valid_domain("sub.example.com")
    assert not is_valid_domain("not a domain")
    assert not is_valid_domain("1.2.3.4")  # IP, not a domain
    print("  ok: wildcards")

def test_url_canonical():
    assert normalize_url("https://Example.COM") == "https://example.com/"
    assert normalize_url("example.com/foo") == "https://example.com/foo"
    assert normalize_url("http://example.com:80/") == "http://example.com/"
    assert normalize_url("https://example.com:443/foo") == "https://example.com/foo"
    assert normalize_url("https://example.com:8443/x") == "https://example.com:8443/x"
    assert normalize_url("https://example.com/a?b=1#frag") == "https://example.com/a?b=1"
    assert normalize_url("https://example.com/a?b=2&a=1") == "https://example.com/a?b=2&a=1"
    # idempotent
    for u in ["https://Example.COM/x?y=1#z", "http://a.b:80/"]:
        assert normalize_url(normalize_url(u)) == normalize_url(u)
    print("  ok: url canonical")

def test_url_parts():
    u = "https://Example.COM:8443/foo/bar?x=1"
    assert url_host(u) == "example.com"
    assert url_scheme(u) == "https"
    assert url_port(u) == 8443
    assert url_path(u) == "/foo/bar"
    assert url_without_query(u) == "https://example.com:8443/foo/bar"
    print("  ok: url parts")

def test_ip():
    assert is_ip("1.2.3.4")
    assert is_ip("::1")
    assert is_ip("2001:db8::1")
    assert not is_ip("example.com")
    assert not is_ip("999.999.999.999")
    print("  ok: ip detection")

def test_dedupe():
    assert dedupe_preserve_order([1,2,1,3,2]) == [1,2,3]
    assert dedupe_urls(["https://x.com", "https://X.com/", "http://x.com"]) == \
        ["https://x.com/", "http://x.com/"]
    assert dedupe_hosts(["A.com", "a.com.", "b.com"]) == ["a.com", "b.com"]
    print("  ok: dedupe")

def test_scope_split():
    lines = ["# comment", "", "*.example.com", "foo.bar", "*.example.com",
             "  FOO.BAR  ", "*.sub.example.com"]
    wc, reg = split_scope_entries(lines)
    assert wc == ["*.example.com", "*.sub.example.com"]
    assert reg == ["foo.bar"]
    print("  ok: scope split")

def test_filter_hosts():
    hosts = ["a.com", "1.2.3.4", "not a domain", "*.b.com", ""]
    out = filter_valid_hosts(hosts)
    assert "a.com" in out and "*.b.com" in out
    assert "1.2.3.4" not in out
    print("  ok: filter valid hosts")

def test_boundary_helpers():
    assert host_from_url("https://example.com/foo") == "example.com"
    assert url_from_host("example.com") == "https://example.com/"
    assert url_from_host("example.com", "http") == "http://example.com/"
    print("  ok: boundary helpers")

if __name__ == "__main__":
    for fn in [test_domain_basics, test_wildcards, test_url_canonical,
               test_url_parts, test_ip, test_dedupe, test_scope_split,
               test_filter_hosts, test_boundary_helpers]:
        print(f"→ {fn.__name__}")
        fn()
    print("\nAll normalize tests passed.")
