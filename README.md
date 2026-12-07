# netscan-diff

Know when something changes on your network. Scan it with nmap on a schedule, and `netscan-diff` tells you what's different since last time: new devices, newly opened ports, upgraded services, and risky services that just appeared.

This is **asset monitoring**, a core blue-team skill. You can't protect a device you don't know exists.

## What it reports

| Change | Why it matters |
|--------|----------------|
| **New hosts** | An unknown device joined your network: a guest, an IoT gadget, or an intruder |
| **Hosts gone** | Something went offline or was unplugged |
| **Newly open ports** | A new service started, maybe software you didn't install |
| **Closed ports** | A service stopped |
| **Service/version changes** | Software was updated or replaced on the same port |
| **MAC address changes** | Same IP, different hardware: DHCP reuse or possible ARP spoofing |
| **Risky services `[!]`** | Telnet, FTP, SMB, RDP, VNC, UPnP, exposed databases, Docker API… |

## Usage

```bash
# Compare two scans
python3 netscan_diff.py old.xml new.xml

# Compare the two newest scans in a folder
python3 netscan_diff.py --latest scans/

# List everything in one scan
python3 netscan_diff.py --summary scan.xml

# Save changes as JSON
python3 netscan_diff.py old.xml new.xml --json changes.json
```

The script exits with code **1** when something changed, so cron or other scripts can alert on it.

### Automated weekly scans

`scan.sh` runs nmap, saves a timestamped XML file to `scans/`, and diffs it against the previous scan:

```bash
sudo ./scan.sh 192.168.1.0/24
```

Run it with `sudo` so nmap can collect MAC addresses and vendors. To scan every Sunday at 2 AM, add this with `sudo crontab -e`:
```cron
0 2 * * 0  /path/to/netscan-diff/scan.sh 192.168.1.0/24 >> /var/log/netscan.log 2>&1
```

Requires [nmap](https://nmap.org/download) and Python 3.8+ (standard library only).

## Try it

```bash
python3 netscan_diff.py samples/scan_week1.xml samples/scan_week2.xml
```

```
NEW HOSTS (1):
  + 192.168.1.77 (Tuya Smart, DE:AD:BE:EF:00:77)
      23/tcp     telnet       BusyBox telnetd  [!] Telnet (cleartext)
      6668/tcp   irc

HOSTS GONE (1):
  - 192.168.1.45 (printer.lan, HP, AA:BB:CC:00:00:45)

NEWLY OPEN PORTS (2):
  + 192.168.1.1      1900/tcp   upnp         MiniUPnP 2.3.3  [!] UPnP
  + 192.168.1.20     8080/tcp   http         Werkzeug httpd 3.0.1 Python 3.12  [!] HTTP alt / admin panel

SERVICE/VERSION CHANGES (1):
  ~ 192.168.1.1      53/tcp     dnsmasq 2.89  ->  dnsmasq 2.90

5 change(s); 4 hosts up now; 3 newly exposed risky service(s)
```

Here's how I'd read that:
- A cheap smart plug joined the network with **Telnet open**. That's a classic Mirai-style botnet target, so it should go on an isolated IoT VLAN.
- The router turned on **UPnP**, which lets devices open ports to the internet on their own. Turn it off unless you need it.
- Someone left a **Flask dev server** running on port 8080 of the laptop.
- The router's DNS server was updated, which is a good change.

The sample scans are a fictional home network.

## Legal

Only scan networks you own or have written permission to scan.

## Roadmap

- [ ] Known-device allowlist (`known_hosts.json`) so only unknown devices raise alerts
- [ ] Discord or email notifications
- [ ] HTML report with history over time
- [ ] CVE lookup for detected service versions
