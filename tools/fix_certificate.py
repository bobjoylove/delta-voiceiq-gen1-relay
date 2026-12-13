#!/usr/bin/env python3
"""Bring a Delta VoiceIQ Gen 1 faucet back online with Delta's cloud.

Why: the faucet's Wi-Fi module trusts exactly one CA, stored in the file
bc2025.crt. It ships with Baltimore CyberTrust Root, which expired on
2025-05-12. Delta's Azure IoT Hub now uses a certificate that chains to
DigiCert Global Root G2, so the faucet can no longer connect and the Delta app,
Alexa and any Home Assistant cloud integration stop working.

What this does: replaces bc2025.crt on the faucet with DigiCert Global Root G2
(embedded below), keeping a copy of the old file next to this script, then
restarts the faucet's Wi-Fi module. Nothing else on the faucet is changed.

Usage (from a computer on the same network as the faucet; Python 3.8+, no extra packages):
    python3 fix_certificate.py 192.168.1.50            # the faucet's IP address
    python3 fix_certificate.py 192.168.1.50 --check    # only report, change nothing
    python3 fix_certificate.py 192.168.1.50 --restore bc2025-backup-XXXXXXXXXXXX.crt

Unofficial; not affiliated with Delta Faucet Company. Use at your own risk.
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.request

CA_FILE = "bc2025.crt"
CHUNK = 512
# DigiCert Global Root G2, SHA-256 fingerprint
# CB:3C:CB:B7:60:31:E5:E0:13:8F:8D:D3:9A:23:F9:DE:47:FF:C3:5E:43:C1:14:4C:EA:27:D4:6A:5A:B1:CB:5F
DIGICERT_G2 = """-----BEGIN CERTIFICATE-----
MIIDjjCCAnagAwIBAgIQAzrx5qcRqaC7KGSxHQn65TANBgkqhkiG9w0BAQsFADBh
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBH
MjAeFw0xMzA4MDExMjAwMDBaFw0zODAxMTUxMjAwMDBaMGExCzAJBgNVBAYTAlVT
MRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5j
b20xIDAeBgNVBAMTF0RpZ2lDZXJ0IEdsb2JhbCBSb290IEcyMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuzfNNNx7a8myaJCtSnX/RrohCgiN9RlUyfuI
2/Ou8jqJkTx65qsGGmvPrC3oXgkkRLpimn7Wo6h+4FR1IAWsULecYxpsMNzaHxmx
1x7e/dfgy5SDN67sH0NO3Xss0r0upS/kqbitOtSZpLYl6ZtrAGCSYP9PIUkY92eQ
q2EGnI/yuum06ZIya7XzV+hdG82MHauVBJVJ8zUtluNJbd134/tJS7SsVQepj5Wz
tCO7TG1F8PapspUwtP1MVYwnSlcUfIKdzXOS0xZKBgyMUNGPHgm+F6HmIcr9g+UQ
vIOlCsRnKPZzFBQ9RnbDhxSJITRNrw9FDKZJobq7nMWxM4MphQIDAQABo0IwQDAP
BgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQUTiJUIBiV
5uNu5g/6+rkS7QYXjzkwDQYJKoZIhvcNAQELBQADggEBAGBnKJRvDkhj6zHd6mcY
1Yl9PMWLSn/pvtsrF9+wX3N3KjITOYFnQoQj8kVnNeyIv/iPsGEMNKSuIEyExtv4
NeF22d+mQrvHRAiGfzZ0JFrabA0UWTW98kndth/Jsw1HKj2ZL7tcu7XUIOGZX1NG
Fdtom/DzMNU+MeKNhJ7jitralj41E6Vf8PlwUHBHQRFXGU7Aj64GxJUTFy8bJZ91
8rGOmaFvE7FBcf6IKshPECBV1/MUReXgRPTqh5Uykw7+U0b6LJ3/iyK5S9kJRaTe
pLiaWN0bfVKfjllDiIGknibVb63dDcY3fe0Dkhvld1927jyNxF1WW6LZZm6zNTfl
MrY=
-----END CERTIFICATE-----
"""
G2_MARKER = "MIIDjjCCAnagAwIBAgIQAzrx5qcRqaC7KGSxHQn65TAN"


def cmd(ip, command, data=None, timeout=30):
    body = {"flags": 0, "command": command}
    if data is not None:
        body["data"] = data
    req = urllib.request.Request("http://%s/command" % ip, json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        j = json.loads(r.read().decode(errors="replace"))
    if j.get("code", 0) != 0:
        raise RuntimeError("%s: %s" % (command.split()[0], str(j.get("response", "")).strip()))
    return str(j.get("response", "")).strip()


def get_file(ip, name):
    try:
        with urllib.request.urlopen("http://%s/%s" % (ip, name), timeout=30) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def upload(ip, name, content):
    try:
        cmd(ip, "fde " + name)
    except RuntimeError:
        pass
    h = re.findall(r"\d+", cmd(ip, "fcr -o %s %d" % (name, len(content))))[-1]
    text = content.decode("latin-1")
    for i in range(0, len(text), CHUNK):
        part = text[i:i + CHUNK]
        cmd(ip, "write %s %d" % (h, len(part)), data=part)
    if get_file(ip, name) != content:
        raise RuntimeError("the file on the faucet does not match what was written")


def describe(content):
    if content is None:
        return "missing"
    text = content.decode("latin-1")
    n = text.count("BEGIN CERTIFICATE")
    if G2_MARKER in text.replace("\n", "") and n == 1:
        return "DigiCert Global Root G2 (already fixed)"
    if n > 1:
        return "%d certificates (custom bundle, e.g. the local relay add-on)" % n
    if b"Baltimore" in content:
        return "Baltimore CyberTrust Root (expired 2025-05-12)"
    return "unknown certificate (%d bytes)" % len(content)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("faucet_ip")
    ap.add_argument("--check", action="store_true", help="report only, change nothing")
    ap.add_argument("--restore", metavar="FILE", help="write a backup file back as bc2025.crt")
    ap.add_argument("--force", action="store_true", help="replace a custom bundle too")
    ap.add_argument("--no-reboot", action="store_true", help="do not restart the Wi-Fi module")
    a = ap.parse_args()
    ip = a.faucet_ip

    try:
        ver = cmd(ip, "ver", timeout=10)
        mac = re.sub(r"[^0-9A-Fa-f]", "", cmd(ip, "get wl.mac", timeout=10)).upper()
    except Exception as e:  # noqa: BLE001
        sys.exit("Cannot reach the faucet's module at %s (%s).\n"
                 "Check the IP (your router's client list) and that this computer can reach it." % (ip, e))
    print("Faucet module: %s\nDevice ID:     %s" % (ver, mac))
    if "DELTA" not in ver.upper() and "BRIZO" not in ver.upper():
        print("Warning: this does not look like a Delta/Brizo VoiceIQ module.")

    current = get_file(ip, CA_FILE)
    print("Current %s: %s" % (CA_FILE, describe(current)))
    if a.check:
        try:
            print("Open connections:\n" + cmd(ip, "list"))
        except Exception:  # noqa: BLE001
            pass
        return

    if a.restore:
        new = open(a.restore, "rb").read()
    else:
        if current is not None and "already fixed" in describe(current):
            print("Nothing to do.")
            return
        if current is not None and current.decode("latin-1").count("BEGIN CERTIFICATE") > 1 and not a.force:
            sys.exit("bc2025.crt holds several certificates, probably set up by the relay add-on. "
                     "Replacing it would break local control; use --force if you really want to.")
        if current is not None:
            backup = "bc2025-backup-%s.crt" % mac
            with open(backup, "wb") as f:
                f.write(current)
            print("Saved the old file as %s" % backup)
        new = DIGICERT_G2.encode()

    print("Writing new %s ..." % CA_FILE)
    upload(ip, "certfix.tmp", new)
    try:
        cmd(ip, "fde " + CA_FILE)
    except RuntimeError:
        pass
    cmd(ip, "fcp certfix.tmp " + CA_FILE)
    if get_file(ip, CA_FILE) != new:
        sys.exit("Verification failed. Run the script again, or use --restore with the backup file.")
    try:
        cmd(ip, "fde certfix.tmp")
    except RuntimeError:
        pass
    print("Done: %s is now %s." % (CA_FILE, describe(new)))
    if not a.no_reboot:
        print("Restarting the faucet's Wi-Fi module; it should reconnect to Delta within a few minutes.")
        try:
            cmd(ip, "reboot", timeout=5)
        except Exception:  # noqa: BLE001
            pass


if __name__ == "__main__":
    main()
