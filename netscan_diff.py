#!/usr/bin/env python3
"""
netscan_diff.py - Spot changes on your network by comparing nmap scans.

Compares two nmap XML scans (-oX) and reports:
  - New hosts (a device you don't recognize just joined)
  - Hosts that disappeared
  - Newly opened ports (a service started, or something was installed)
  - Closed ports
  - Service or version changes on the same port
  - Risky services that are newly exposed (Telnet, SMB, RDP, VNC...)

Usage:
  python3 netscan_diff.py old.xml new.xml
  python3 netscan_diff.py old.xml new.xml --json changes.json
  python3 netscan_diff.py --summary scan.xml      # just list one scan
  python3 netscan_diff.py --latest scans/         # diff the two newest scans in a folder

Standard library only. Run scans with scan.sh, or:
  nmap -sV -T4 192.168.1.0/24 -oX scans/scan_$(date +%F).xml
"""

import argparse
import glob
import json
import os
import sys
import xml.etree.ElementTree as ET

# Ports worth an extra warning if they show up
RISKY_PORTS = {
    21: "FTP (cleartext)", 23: "Telnet (cleartext)", 69: "TFTP",
    135: "MS RPC", 139: "NetBIOS", 445: "SMB", 1433: "MS SQL",
    1900: "UPnP", 2375: "Docker API (no TLS)", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP alt / admin panel", 9200: "Elasticsearch", 27017: "MongoDB",
}


def parse_scan(path):
    """Return (scan_info, hosts). hosts = {ip: {...host info, 'ports': {...}}}."""
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, FileNotFoundError) as e:
        sys.exit(f"Could not read {path}: {e}")
    if root.tag != "nmaprun":
        sys.exit(f"{path} is not an nmap XML file (run nmap with -oX)")

    info = {"file": path, "started": root.get("startstr", "?"),
            "args": root.get("args", "")}
    hosts = {}
    for h in root.findall("host"):
        status = h.find("status")
        if status is not None and status.get("state") != "up":
            continue
        ip, mac, vendor = None, None, None
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                ip = a.get("addr")
            elif a.get("addrtype") == "mac":
                mac, vendor = a.get("addr"), a.get("vendor")
        if not ip:
            continue
        hn = h.find("hostnames/hostname")
        ports = {}
        for p in h.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            key = f"{p.get('portid')}/{p.get('protocol')}"
            ports[key] = {
                "service": svc.get("name", "") if svc is not None else "",
                "version": " ".join(filter(None, [
                    svc.get("product"), svc.get("version"), svc.get("extrainfo")
                ])) if svc is not None else "",
            }
        hosts[ip] = {"hostname": hn.get("name") if hn is not None else "",
                     "mac": mac or "", "vendor": vendor or "", "ports": ports}
    return info, hosts


def label(ip, host):
    extra = [x for x in (host["hostname"], host["vendor"], host["mac"]) if x]
    return f"{ip} ({', '.join(extra)})" if extra else ip


def risk_note(port_key):
    port = int(port_key.split("/")[0])
    return f"  [!] {RISKY_PORTS[port]}" if port in RISKY_PORTS else ""


def diff(old, new):
    changes = {"new_hosts": [], "gone_hosts": [], "opened": [], "closed": [],
               "changed": [], "mac_changed": []}

    for ip in sorted(set(new) - set(old), key=ip_sort):
        changes["new_hosts"].append({"ip": ip, **new[ip]})
    for ip in sorted(set(old) - set(new), key=ip_sort):
        changes["gone_hosts"].append({"ip": ip, **old[ip]})

    for ip in sorted(set(old) & set(new), key=ip_sort):
        o, n = old[ip], new[ip]
        if o["mac"] and n["mac"] and o["mac"] != n["mac"]:
            # same IP, different hardware: DHCP reuse, or possible spoofing
            changes["mac_changed"].append({"ip": ip, "old": o["mac"], "new": n["mac"]})
        for port in sorted(set(n["ports"]) - set(o["ports"]), key=port_sort):
            changes["opened"].append({"ip": ip, "port": port, **n["ports"][port]})
        for port in sorted(set(o["ports"]) - set(n["ports"]), key=port_sort):
            changes["closed"].append({"ip": ip, "port": port, **o["ports"][port]})
        for port in sorted(set(o["ports"]) & set(n["ports"]), key=port_sort):
            if o["ports"][port] != n["ports"][port]:
                changes["changed"].append({"ip": ip, "port": port,
                                           "old": o["ports"][port], "new": n["ports"][port]})
    return changes


def ip_sort(ip):
    try:
        return tuple(int(x) for x in ip.split("."))
    except ValueError:
        return (999, ip)


def port_sort(p):
    return int(p.split("/")[0])


def print_diff(old_info, new_info, new_hosts, ch):
    line = "-" * 64
    print(f"\n{line}\n  NETWORK CHANGES\n{line}")
    print(f"Old scan: {old_info['started']}  ({old_info['file']})")
    print(f"New scan: {new_info['started']}  ({new_info['file']})")

    print(f"\nNEW HOSTS ({len(ch['new_hosts'])}):")
    for h in ch["new_hosts"]:
        print(f"  + {label(h['ip'], h)}")
        for port, svc in sorted(h["ports"].items(), key=lambda x: port_sort(x[0])):
            print(f"      {port:<10} {svc['service']:<12} {svc['version']}{risk_note(port)}")

    print(f"\nHOSTS GONE ({len(ch['gone_hosts'])}):")
    for h in ch["gone_hosts"]:
        print(f"  - {label(h['ip'], h)}")

    print(f"\nNEWLY OPEN PORTS ({len(ch['opened'])}):")
    for c in ch["opened"]:
        print(f"  + {c['ip']:<16} {c['port']:<10} {c['service']:<12} {c['version']}{risk_note(c['port'])}")

    print(f"\nCLOSED PORTS ({len(ch['closed'])}):")
    for c in ch["closed"]:
        print(f"  - {c['ip']:<16} {c['port']:<10} {c['service']}")

    print(f"\nSERVICE/VERSION CHANGES ({len(ch['changed'])}):")
    for c in ch["changed"]:
        print(f"  ~ {c['ip']:<16} {c['port']:<10} "
              f"{c['old']['version'] or c['old']['service']}  ->  {c['new']['version'] or c['new']['service']}")

    if ch["mac_changed"]:
        print(f"\nMAC ADDRESS CHANGES ({len(ch['mac_changed'])}):  (DHCP reuse or possible spoofing)")
        for c in ch["mac_changed"]:
            print(f"  ! {c['ip']:<16} {c['old']} -> {c['new']}")

    risky = [c for c in ch["opened"] if risk_note(c["port"])]
    risky += [{"ip": h["ip"], "port": p} for h in ch["new_hosts"] for p in h["ports"] if risk_note(p)]
    total = sum(len(v) for v in ch.values())
    print(f"\n{line}")
    print(f"{total} change(s); {len(new_hosts)} hosts up now; "
          f"{len(risky)} newly exposed risky service(s)")
    print(line)
    return total


def print_summary(info, hosts):
    print(f"\nScan {info['started']}: {len(hosts)} hosts up  ({info['file']})")
    for ip in sorted(hosts, key=ip_sort):
        h = hosts[ip]
        print(f"\n  {label(ip, h)}")
        for port, svc in sorted(h["ports"].items(), key=lambda x: port_sort(x[0])):
            print(f"      {port:<10} {svc['service']:<12} {svc['version']}{risk_note(port)}")
        if not h["ports"]:
            print("      (no open ports found)")


def main():
    ap = argparse.ArgumentParser(description="Compare nmap XML scans to spot network changes.")
    ap.add_argument("scans", nargs="*", help="old.xml new.xml")
    ap.add_argument("--latest", metavar="DIR", help="diff the two newest .xml scans in DIR")
    ap.add_argument("--summary", metavar="XML", help="print one scan and exit")
    ap.add_argument("--json", metavar="FILE", help="save the changes as JSON")
    args = ap.parse_args()

    if args.summary:
        print_summary(*parse_scan(args.summary))
        return
    if args.latest:
        files = sorted(glob.glob(os.path.join(args.latest, "*.xml")), key=os.path.getmtime)
        if len(files) < 2:
            sys.exit(f"Need at least 2 .xml scans in {args.latest}")
        old_path, new_path = files[-2], files[-1]
    elif len(args.scans) == 2:
        old_path, new_path = args.scans
    else:
        ap.error("give two scan files, or --latest DIR, or --summary XML")

    old_info, old = parse_scan(old_path)
    new_info, new = parse_scan(new_path)
    changes = diff(old, new)
    total = print_diff(old_info, new_info, new, changes)
    if args.json:
        with open(args.json, "w") as f:
            json.dump({"old": old_info, "new": new_info, "changes": changes}, f, indent=2)
        print(f"Saved to {args.json}")
    sys.exit(1 if total else 0)  # non-zero when something changed (for cron alerts)


if __name__ == "__main__":
    main()
