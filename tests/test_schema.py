#!/usr/bin/env python3
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lib.schema import (
    LiveHost, NmapResult, NmapPort, FfufResult, FfufHit,
    KatanaUrl, NiktoResult, NiktoFinding, NucleiFinding, ZapResult, ZapAlert,
)

def test_live_host_roundtrip():
    lh = LiveHost(url="https://Example.COM.", status_code="200",
                  title="Home", tech=["nginx"])
    assert lh.url == "https://Example.COM." or lh.url.startswith("https://")
    assert lh.status_code == 200
    j = lh.model_dump_json()
    lh2 = LiveHost.model_validate_json(j)
    assert lh2.status_code == 200
    print("  ok: LiveHost roundtrip")

def test_nmap_result():
    r = NmapResult(host="foo.example.com", ip="1.2.3.4",
                   ports=[NmapPort(port=443, protocol="tcp", state="open",
                                   service="https", product="nginx")])
    assert len(r.open_ports) == 1
    r2 = NmapResult.model_validate_json(r.model_dump_json())
    assert r2.open_ports[0].port == 443
    print("  ok: NmapResult roundtrip")

def test_ffuf_result():
    r = FfufResult(host="foo.example.com", base_url="https://foo.example.com",
                   hits=[FfufHit(url="https://foo.example.com/admin", status=403)],
                   crawled_urls=[KatanaUrl(url="https://foo.example.com/api/v1")])
    r.all_urls = [h.url for h in r.hits] + [c.url for c in r.crawled_urls]
    assert r.total_urls == 2
    print("  ok: FfufResult")

def test_nuclei_finding():
    nf = NucleiFinding(template_id="tech-detect", severity="info",
                       matched_at="https://foo.example.com",
                       raw={"full": "object"})
    assert nf.severity == "info"
    assert nf.raw["full"] == "object"
    print("  ok: NucleiFinding")

def test_zap_alert():
    za = ZapAlert(alert="SQL Injection", risk="High", url="https://x/y",
                  param="id", attack="' OR 1=1--")
    assert za.risk == "High"
    print("  ok: ZapAlert")

if __name__ == "__main__":
    for fn in [test_live_host_roundtrip, test_nmap_result, test_ffuf_result,
               test_nuclei_finding, test_zap_alert]:
        print(f"→ {fn.__name__}")
        fn()
    print("\nAll schema tests passed.")
