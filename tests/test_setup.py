"""Tests for automatic faucet setup (provision.py) and tools/fix_certificate.py.

Run from the repo root:  python3 tests/test_setup.py      (needs the openssl command)
"""
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "delta_relay"))
sys.path.insert(0, os.path.join(ROOT, "tests"))
import provision  # noqa: E402
from fake_module import FakeModule  # noqa: E402

DEV = "AABBCCDDEEFF"          # fake device ID used only in tests
FAILED = []


def check(name, ok):
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        FAILED.append(name)


def fake_device_files(tmp):
    """A self-signed 'faucet identity' like the real one (CN = device ID)."""
    key, crt = os.path.join(tmp, "dk.pem"), os.path.join(tmp, "dc.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
                    "-keyout", key, "-out", crt, "-subj", f"/CN={DEV}"], check=True, capture_output=True)
    return {f"{DEV}-cert.pem": open(crt, "rb").read(), f"{DEV}-key.pem": open(key, "rb").read(),
            "bc2025.crt": b"0\x82\x03w0\x82\x02_ fake Baltimore CyberTrust Root DER",
            "devProps.txt": b"{}"}


def tls_check(cert_dir, bundle):
    """The faucet's view: trust only the bundle, connect with the hub's name."""
    srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv.set_ciphers("ECDHE+AESGCM:@SECLEVEL=1")
    srv.load_cert_chain(os.path.join(cert_dir, "server.pem"), os.path.join(cert_dir, "server.key"))
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(1)
    port = ls.getsockname()[1]

    def serve():
        c, _ = ls.accept()
        try:
            srv.wrap_socket(c, server_side=True).close()
        except Exception:  # noqa: BLE001
            pass
    threading.Thread(target=serve, daemon=True).start()
    cli = ssl.create_default_context(cadata=bundle.decode())
    cli.maximum_version = ssl.TLSVersion.TLSv1_2
    cli.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")
    with socket.create_connection(("127.0.0.1", port)) as s:
        with cli.wrap_socket(s, server_hostname=provision.HUB) as t:
            return t.cipher()[0]


def main():
    logs = []
    log = logs.append
    with tempfile.TemporaryDirectory() as tmp:
        files = fake_device_files(tmp)
        original_ca = files["bc2025.crt"]

        # 1. first run: faucet not redirected yet
        fm = FakeModule(DEV, files, hub_ip="20.44.8.224")
        cd = os.path.join(tmp, "certs")
        st = provision.setup_faucet(fm.ip, cd, log)
        check("device ID read from MAC", st["device_id"] == DEV)
        check("faucet cert+key copied", open(os.path.join(cd, "device-cert.pem"), "rb").read()
              == files[f"{DEV}-cert.pem"])
        check("device key is private", oct(os.stat(os.path.join(cd, "device-key.pem")).st_mode & 0o777) == "0o600")
        check("relay CA + server cert created", all(os.path.exists(os.path.join(cd, f))
              for f in ("relay-ca.pem", "relay-ca.key", "server.pem", "server.key")))
        bundle = provision.faucet_ca_bundle(cd)
        check("bundle installed on faucet", fm.files["bc2025.crt"] == bundle)
        check("bundle = DigiCert first, then relay CA", bundle.decode().count("BEGIN CERTIFICATE") == 2
              and bundle.decode().startswith(provision.DIGICERT_G2))
        check("original CA backed up", open(os.path.join(cd, "bc2025-original.crt"), "rb").read() == original_ca)
        check("all writes <= 512 bytes", all(int(c.split()[2]) <= 512 for c in fm.commands if c.startswith("write")))
        check("state = waiting for DNS", st["state"] == "waiting for DNS override" and not st["dns_redirected"])
        check("no module restart without DNS", fm.reboots == 0)
        check("faucet trusts relay server cert (TLS 1.2, faucet cipher)",
              tls_check(cd, bundle) == "ECDHE-RSA-AES128-GCM-SHA256")

        # 2. second run after DNS override: nothing rewritten, no restart
        fm.hub_ip = "192.168.1.10"
        n_writes = sum(c.startswith("write") for c in fm.commands)
        server_before = open(os.path.join(cd, "server.pem")).read()
        st = provision.setup_faucet(fm.ip, cd, log)
        check("re-run: state ready", st["state"] == "ready" and st["dns_redirected"])
        check("re-run: no new writes", sum(c.startswith("write") for c in fm.commands) == n_writes)
        check("re-run: certs kept", open(os.path.join(cd, "server.pem")).read() == server_before)
        check("re-run: no restart", fm.reboots == 0)
        fm.stop()

        # 3. new faucet, DNS already redirected: install, then restart module once
        fm2 = FakeModule(DEV, files, hub_ip="10.0.0.5")
        cd2 = os.path.join(tmp, "certs2")
        st = provision.setup_faucet(fm2.ip, cd2, log)
        check("DNS ready + new install -> module restarted", fm2.reboots == 1 and st.get("module_restarted"))
        check("each install gets its own CA", open(os.path.join(cd2, "relay-ca.pem")).read()
              != open(os.path.join(cd, "relay-ca.pem")).read())
        fm2.stop()

        # 4. unreachable faucet
        try:
            provision.setup_faucet("127.0.0.1:1", os.path.join(tmp, "c3"), log)
            check("unreachable faucet raises SetupError", False)
        except provision.SetupError:
            check("unreachable faucet raises SetupError", True)

        # 5. tools/fix_certificate.py
        fix = [sys.executable, os.path.join(ROOT, "tools", "fix_certificate.py")]
        fm3 = FakeModule(DEV, files)
        r = subprocess.run(fix + [fm3.ip, "--check"], capture_output=True, text=True, cwd=tmp)
        check("fix --check reports Baltimore, changes nothing",
              "Baltimore" in r.stdout and fm3.files["bc2025.crt"] == original_ca)
        r = subprocess.run(fix + [fm3.ip], capture_output=True, text=True, cwd=tmp)
        check("fix writes DigiCert G2", fm3.files["bc2025.crt"] == provision.DIGICERT_G2.encode())
        check("fix saves backup", open(os.path.join(tmp, f"bc2025-backup-{DEV}.crt"), "rb").read() == original_ca)
        check("fix restarts module", fm3.reboots == 1)
        check("fix removes temp file", "certfix.tmp" not in fm3.files)
        r = subprocess.run(fix + [fm3.ip], capture_output=True, text=True, cwd=tmp)
        check("fix is idempotent", "Nothing to do" in r.stdout and fm3.reboots == 1)
        r = subprocess.run(fix + [fm3.ip, "--restore", f"bc2025-backup-{DEV}.crt", "--no-reboot"],
                           capture_output=True, text=True, cwd=tmp)
        check("fix --restore puts original back", fm3.files["bc2025.crt"] == original_ca)
        fm3.files["bc2025.crt"] = bundle
        r = subprocess.run(fix + [fm3.ip], capture_output=True, text=True, cwd=tmp)
        check("fix refuses to overwrite relay bundle", r.returncode != 0 and fm3.files["bc2025.crt"] == bundle)
        fm3.stop()

    print("ALL PASS" if not FAILED else f"{len(FAILED)} FAILED")
    sys.exit(1 if FAILED else 0)


if __name__ == "__main__":
    main()
