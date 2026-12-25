#!/usr/bin/env python3
"""
nmap_xml_to_json.py — convert an nmap -oX XML report into a clean JSON file.
No third-party deps (stdlib xml.etree only), so it runs on a bare Debian box.

Usage: nmap_xml_to_json.py input.xml output.json
"""
import sys
import json
import xml.etree.ElementTree as ET


def parse_host(host_el):
    out = {
        "addresses": [],
        "hostnames": [],
        "status": None,
        "ports": [],
        "os_guesses": [],
    }

    status_el = host_el.find("status")
    if status_el is not None:
        out["status"] = status_el.get("state")

    for addr in host_el.findall("address"):
        out["addresses"].append(
            {"addr": addr.get("addr"), "type": addr.get("addrtype")}
        )

    hostnames_el = host_el.find("hostnames")
    if hostnames_el is not None:
        for hn in hostnames_el.findall("hostname"):
            out["hostnames"].append(hn.get("name"))

    ports_el = host_el.find("ports")
    if ports_el is not None:
        for port in ports_el.findall("port"):
            p = {
                "port": port.get("portid"),
                "protocol": port.get("protocol"),
                "state": None,
                "reason": None,
                "service": None,
                "product": None,
                "version": None,
                "extrainfo": None,
                "scripts": {},
            }
            state_el = port.find("state")
            if state_el is not None:
                p["state"] = state_el.get("state")
                p["reason"] = state_el.get("reason")

            service_el = port.find("service")
            if service_el is not None:
                p["service"] = service_el.get("name")
                p["product"] = service_el.get("product")
                p["version"] = service_el.get("version")
                p["extrainfo"] = service_el.get("extrainfo")

            for script in port.findall("script"):
                p["scripts"][script.get("id")] = script.get("output")

            out["ports"].append(p)

    os_el = host_el.find("os")
    if os_el is not None:
        for match in os_el.findall("osmatch"):
            out["os_guesses"].append(
                {"name": match.get("name"), "accuracy": match.get("accuracy")}
            )

    return out


def main():
    if len(sys.argv) != 3:
        print("usage: nmap_xml_to_json.py input.xml output.json", file=sys.stderr)
        sys.exit(1)

    xml_path, json_path = sys.argv[1], sys.argv[2]

    try:
        tree = ET.parse(xml_path)
    except (ET.ParseError, FileNotFoundError) as exc:
        # Still write a valid (empty) JSON file so downstream tooling
        # that expects every target to have a results file doesn't choke.
        with open(json_path, "w") as fh:
            json.dump({"error": str(exc), "hosts": []}, fh, indent=2)
        sys.exit(0)

    root = tree.getroot()
    result = {
        "scan_args": root.get("args"),
        "start_time": root.get("startstr"),
        "nmap_version": root.get("version"),
        "hosts": [parse_host(h) for h in root.findall("host")],
    }

    with open(json_path, "w") as fh:
        json.dump(result, fh, indent=2)


if __name__ == "__main__":
    main()
