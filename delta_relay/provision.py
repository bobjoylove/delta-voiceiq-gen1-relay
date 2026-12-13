"""Certificate generation and automatic faucet setup for the Delta faucet relay.

The faucet's Wi-Fi module (ZentriOS) has an HTTP command API on port 80:
    POST http://<faucet>/command   {"flags": 0, "command": "<cmd>"}  -> {"code": 0, "response": "..."}
    GET  http://<faucet>/<file>    reads a file from the module's flash
It has no authentication; keep the faucet on an isolated network (see README).

Setup steps (each is skipped when already done, so this is safe to run on every start):
  1. read the faucet's device ID (its Wi-Fi MAC, e.g. 84:71:27:AA:BB:CC -> 847127AABBCC);
  2. copy the faucet's own X.509 certificate and key off the module (the relay
     uses them to talk to Delta's cloud on the faucet's behalf);
  3. create this relay's own CA and server certificate (once per install);
  4. write DigiCert Global Root G2 + the relay CA into bc2025.crt, the only CA
     file the faucet uses (the original is backed up first);
  5. check where the faucet's DNS sends Delta's hub hostname.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import subprocess
import tempfile
import urllib.error
import urllib.request

HUB = "touch2Ovoice-IoTHub.azure-devices.net"
CA_FILE_ON_FAUCET = "bc2025.crt"        # the controller resets the CA setting to this name at boot
STAGING_FILE = "relaybundle.crt"
CHUNK = 512                              # largest write the module accepts in one request

# DigiCert Global Root G2 (public root; Delta's Azure IoT Hub chains to it since 2025).
# SHA-256 fingerprint CB:3C:CB:B7:60:31:E5:E0:13:8F:8D:D3:9A:23:F9:DE:47:FF:C3:5E:43:C1:14:4C:EA:27:D4:6A:5A:B1:CB:5F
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

# Subject names come from -subj; [dn] must stay empty (with "prompt = no" and a
# default name, LibreSSL ignores -subj).
OPENSSL_CNF = """[req]
distinguished_name = dn
[dn]
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[v3_server]
subjectAltName = DNS:{hub},DNS:*.azure-devices.net
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
""".format(hub=HUB)


class SetupError(Exception):
    pass


# ---------------------------------------------------------------- certificates
def _openssl(*args: str) -> None:
    r = subprocess.run(["openssl", *args], capture_output=True, text=True)
    if r.returncode:
        raise SetupError(f"openssl {args[0]} failed: {r.stderr.strip()[:300]}")


def _private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def ensure_relay_certs(cert_dir: str, log) -> None:
    """Create the relay CA (relay-ca.pem/.key) and the server certificate the
    faucet will see (server.pem/.key), if they do not exist yet."""
    os.makedirs(cert_dir, exist_ok=True)
    ca_pem, ca_key = os.path.join(cert_dir, "relay-ca.pem"), os.path.join(cert_dir, "relay-ca.key")
    srv_pem, srv_key = os.path.join(cert_dir, "server.pem"), os.path.join(cert_dir, "server.key")
    if os.path.exists(srv_pem) and os.path.exists(srv_key):
        return
    with tempfile.TemporaryDirectory() as tmp:
        cnf = os.path.join(tmp, "openssl.cnf")
        with open(cnf, "w") as f:
            f.write(OPENSSL_CNF)
        if not (os.path.exists(ca_pem) and os.path.exists(ca_key)):
            log("creating this install's relay CA")
            _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "7300",
                     "-keyout", ca_key, "-out", ca_pem, "-config", cnf, "-extensions", "v3_ca",
                     "-subj", f"/O=Home Assistant/CN=Delta Faucet Relay CA {secrets.token_hex(4)}")
            _private(ca_key)
        log("creating the relay's server certificate")
        csr = os.path.join(tmp, "server.csr")
        _openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", srv_key, "-out", csr,
                 "-config", cnf, "-subj", f"/CN={HUB}")
        _private(srv_key)
        _openssl("x509", "-req", "-in", csr, "-CA", ca_pem, "-CAkey", ca_key,
                 "-set_serial", str(int.from_bytes(secrets.token_bytes(8), "big")),
                 "-days", "3650", "-sha256", "-out", srv_pem, "-extfile", cnf, "-extensions", "v3_server")


def faucet_ca_bundle(cert_dir: str) -> bytes | None:
    """DigiCert G2 first (so the faucet can still reach Delta directly if the DNS
    override disappears), then this install's relay CA."""
    try:
        with open(os.path.join(cert_dir, "relay-ca.pem")) as f:
            ca = f.read()
    except OSError:
        return None
    m = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----\n?", ca, re.S)
    if not m:
        return None
    return (DIGICERT_G2 + m.group(0).rstrip("\n") + "\n").encode()


# ---------------------------------------------------------------- faucet module API
class Module:
    def __init__(self, ip: str, timeout: float = 30) -> None:
        self.ip, self.timeout = ip, timeout

    def cmd(self, command: str, data: str | None = None) -> str:
        body = {"flags": 0, "command": command}
        if data is not None:
            body["data"] = data
        req = urllib.request.Request(f"http://{self.ip}/command", json.dumps(body).encode(),
                                     {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            j = json.loads(r.read().decode(errors="replace"))
        resp = str(j.get("response", "")).strip()
        if j.get("code", 0) != 0:
            raise SetupError(f"faucet command {command.split()[0]!r} failed: {resp or j.get('code')}")
        return resp

    def get_file(self, name: str) -> bytes | None:
        try:
            with urllib.request.urlopen(f"http://{self.ip}/{name}", timeout=self.timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise

    def device_id(self) -> str:
        mac = self.cmd("get wl.mac")
        did = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
        if len(did) != 12:
            raise SetupError(f"unexpected MAC from faucet: {mac!r}")
        return did

    def upload(self, name: str, content: bytes) -> None:
        try:
            self.cmd(f"fde {name}")
        except SetupError:
            pass  # did not exist
        handle = re.findall(r"\d+", self.cmd(f"fcr -o {name} {len(content)}"))
        if not handle:
            raise SetupError("faucet did not return a file handle")
        h = handle[-1]
        text = content.decode("ascii")
        for i in range(0, len(text), CHUNK):
            part = text[i:i + CHUNK]
            self.cmd(f"write {h} {len(part)}", data=part)
        if self.get_file(name) != content:
            raise SetupError(f"verification of {name} on the faucet failed")

    def resolve(self, host: str) -> str:
        return self.cmd(f"nlo {host}").splitlines()[-1].strip()


# ---------------------------------------------------------------- setup
def setup_faucet(faucet_ip: str, cert_dir: str, log, reboot_if_needed: bool = True) -> dict:
    """Run the setup steps. Returns a status dict for Home Assistant."""
    st: dict = {"faucet_ip": faucet_ip, "state": "error"}
    m = Module(faucet_ip)
    try:
        did = m.device_id()
    except Exception as e:  # noqa: BLE001
        raise SetupError(f"faucet not reachable at {faucet_ip} ({e})") from e
    st["device_id"] = did
    try:
        st["firmware"] = m.cmd("ver")
    except Exception:  # noqa: BLE001
        pass

    # 1. the faucet's own identity
    cert_p, key_p = os.path.join(cert_dir, "device-cert.pem"), os.path.join(cert_dir, "device-key.pem")
    if not (os.path.exists(cert_p) and os.path.exists(key_p)):
        cert, key = m.get_file(f"{did}-cert.pem"), m.get_file(f"{did}-key.pem")
        if not (cert and key and b"BEGIN CERTIFICATE" in cert and b"PRIVATE KEY" in key):
            raise SetupError(f"could not read {did}-cert.pem / {did}-key.pem from the faucet")
        os.makedirs(cert_dir, exist_ok=True)
        with open(cert_p, "wb") as f:
            f.write(cert)
        with open(key_p, "wb") as f:
            f.write(key)
        _private(key_p)
        log(f"copied the faucet's certificate and key ({did})")

    # 2. relay certificates
    ensure_relay_certs(cert_dir, log)
    bundle = faucet_ca_bundle(cert_dir)

    # 3. CA file on the faucet
    installed_now = False
    if bundle is None:
        st["ca_file"] = "skipped (relay CA not found; existing manual install?)"
        log("relay CA not found next to server.pem; not touching the faucet's CA file")
    else:
        current = m.get_file(CA_FILE_ON_FAUCET)
        if current == bundle:
            st["ca_file"] = "installed"
        else:
            backup = os.path.join(cert_dir, "bc2025-original.crt")
            if current is not None and not os.path.exists(backup):
                with open(backup, "wb") as f:
                    f.write(current)
                log(f"backed up the faucet's original {CA_FILE_ON_FAUCET} to {backup}")
            log(f"installing DigiCert G2 + relay CA as {CA_FILE_ON_FAUCET} on the faucet")
            m.upload(STAGING_FILE, bundle)
            try:
                m.cmd(f"fde {CA_FILE_ON_FAUCET}")
            except SetupError:
                pass
            m.cmd(f"fcp {STAGING_FILE} {CA_FILE_ON_FAUCET}")
            if m.get_file(CA_FILE_ON_FAUCET) != bundle:
                if current is not None:  # put the original back
                    m.upload(CA_FILE_ON_FAUCET, current)
                raise SetupError(f"could not verify the new {CA_FILE_ON_FAUCET}; original restored")
            st["ca_file"] = "installed"
            installed_now = True

    # 4. DNS
    try:
        ip = m.resolve(HUB)
        st["hub_resolves_to"] = ip
        st["dns_redirected"] = ipaddress.ip_address(ip).is_private
    except Exception as e:  # noqa: BLE001
        st["hub_resolves_to"] = f"lookup failed: {e}"
        st["dns_redirected"] = False

    if not st["dns_redirected"]:
        st["state"] = "waiting for DNS override"
        log(f"faucet resolves {HUB} to {st['hub_resolves_to']}: add a DNS override on your router "
            "that points this name at Home Assistant's IP (see the add-on documentation)")
    else:
        st["state"] = "ready"
        if installed_now and reboot_if_needed:
            log("restarting the faucet's Wi-Fi module so it connects through the relay")
            try:
                m.cmd("reboot")
            except Exception:  # noqa: BLE001
                pass  # the module drops the HTTP connection while rebooting
            st["module_restarted"] = True
    return st


def reboot_module(faucet_ip: str) -> None:
    try:
        Module(faucet_ip, timeout=10).cmd("reboot")
    except Exception:  # noqa: BLE001
        pass
