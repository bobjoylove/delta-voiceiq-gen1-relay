"""End-to-end tests for relay.py: simulated faucet module (setup), faucet (TLS client)
and Delta cloud (TLS server). Run from the repo root:  python3 tests/test_relay.py
"""
import asyncio, os, ssl, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "delta_relay"))
sys.path.insert(0, os.path.join(ROOT, "tests"))
from fake_module import FakeModule  # noqa: E402
from test_setup import fake_device_files, DEV  # noqa: E402

TMP = tempfile.mkdtemp()
FM = FakeModule(DEV, fake_device_files(TMP), hub_ip="192.168.1.10")
# first entry = where setup reaches the module API; second = allowlisted peer address
os.environ.update(RELAY_DIR=f"{TMP}/share", CERT_DIR=f"{TMP}/certs", LISTEN_PORT="18883", MODE="hybrid",
                  FAUCET_IP=f"{FM.ip},127.0.0.1", HANDWASH_SECONDS="1")
import relay  # noqa: E402

os.makedirs(relay.DIR, exist_ok=True)
SETUP = relay.initial_setup()
relay.configure(relay.cert_cn(relay.DEVICE_CERT))
T = relay.CERT_DIR
HUB = relay.HUB
CLOUD_PORT = 18884
PUBS = []
cloud_conns = []      # (reader, writer) of fake cloud sessions
cloud_got = []        # packets received by fake cloud


def connect_pkt(cid):
    vh = relay.enc_str("MQTT") + bytes([4, 0x82]) + (55).to_bytes(2, "big")
    pl = relay.enc_str(cid) + relay.enc_str(f"{HUB}/{cid}/api")
    body = vh + pl
    return bytes([0x10]) + relay.enc_len(len(body)) + body


def subscribe_pkt(pid, topic):
    body = pid.to_bytes(2, "big") + relay.enc_str(topic) + b"\0"
    return bytes([0x82]) + relay.enc_len(len(body)) + body


async def fake_cloud(r, w):
    cloud_conns.append((r, w))
    fr = relay.Framer()
    while data := await r.read(65536):
        for p in fr.feed(data):
            f, b = relay.split(p)
            d = relay.decode(f, b)
            cloud_got.append(d)
            if d["type"] == "CONNECT":
                w.write(bytes([0x20, 2, 0, 0]))
            elif d["type"] == "SUBSCRIBE":
                body = d["packet_id"].to_bytes(2, "big") + b"\0"
                w.write(bytes([0x90]) + relay.enc_len(len(body)) + body)
            await w.drain()


async def faucet(cid=DEV, send_connect=True):
    ctx = ssl.create_default_context(cafile=f"{T}/relay-ca.pem")
    r, w = await asyncio.open_connection("127.0.0.1", 18883, ssl=ctx, server_hostname=HUB)
    got = []
    fr = relay.Framer()

    async def reader():
        while data := await r.read(65536):
            for p in fr.feed(data):
                f, b = relay.split(p)
                got.append(relay.decode(f, b))
    task = asyncio.create_task(reader())
    if send_connect:
        w.write(connect_pkt(cid))
        await w.drain()
    return r, w, got, task


async def wait(cond, t=5):
    end = time.monotonic() + t
    while time.monotonic() < end:
        if cond():
            return True
        await asyncio.sleep(0.05)
    return False


def check(name, ok):
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        check.failed = True


check.failed = False


async def main():
    check("initial setup ready", SETUP and SETUP["state"] == "ready" and FM.files["bc2025.crt"].count(b"BEGIN CERTIFICATE") == 2)
    check("device ID configured from faucet", relay.DEVICE_ID == DEV and relay.BASE == f"delta_faucet/{DEV}")
    # fake cloud TLS server with the relay's server cert (CN = hub name)
    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cctx.load_cert_chain(f"{T}/server.pem", f"{T}/server.key")
    csrv = await asyncio.start_server(fake_cloud, "127.0.0.1", CLOUD_PORT, ssl=cctx)
    relay.resolve_public = lambda name: "127.0.0.1"
    relay.HUB_PORT = CLOUD_PORT

    # relay server (as main() would set it up)
    srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv.minimum_version = ssl.TLSVersion.TLSv1_2
    srv.set_ciphers("ECDHE+AESGCM:@SECLEVEL=1")
    srv.load_cert_chain(f"{T}/server.pem", f"{T}/server.key")
    relay.UP_CTX = ssl.create_default_context(cafile=f"{T}/relay-ca.pem")
    relay.UP_CTX.load_cert_chain(relay.DEVICE_CERT, relay.DEVICE_KEY)
    relay.BRIDGE = relay.Bridge(asyncio.get_running_loop())
    relay.BRIDGE.pub = lambda sub, payload, retain=False: PUBS.append((sub, payload))
    rsrv = await asyncio.start_server(relay.handle, "127.0.0.1", 18883, ssl=srv)
    B = relay.BRIDGE

    # 1. wrong client id is rejected and never reaches the cloud
    r, w, got, t = await faucet("BADCLIENT")
    await wait(lambda: t.done(), 3)
    check("wrong client id rejected, no upstream", t.done() and not cloud_conns and B.session is None)

    # 2. no CONNECT: closed after CONNECT_TIMEOUT (shortened)
    relay.CONNECT_TIMEOUT = 1
    r, w, got, t = await faucet(send_connect=False)
    await wait(lambda: t.done(), 4)
    check("silent TLS client dropped, no upstream", t.done() and not cloud_conns)

    # 3. real faucet: CONNECT goes upstream, CONNACK comes back
    r, w, got, t = await faucet()
    ok = await wait(lambda: any(d["type"] == "CONNACK" for d in got))
    check("faucet CONNECT relayed, CONNACK received", ok and len(cloud_conns) == 1)
    s1 = B.session
    check("not ready before SUBSCRIBE", not s1.ready.is_set())
    w.write(subscribe_pkt(2, f"devices/{DEV}/messages/devicebound/#"))
    await w.drain()
    check("ready after SUBSCRIBE", await wait(lambda: s1.ready.is_set()))

    # 4. cloud allowlist
    cw = cloud_conns[0][1]
    good = relay.build_publish(relay.c2d_topic(), b'{ "state": "on" }')
    bad1 = relay.build_publish(relay.c2d_topic(), b'{ "fwUpdate": "http://x/appA.hex" }')
    bad2 = relay.build_publish("$iothub/methods/POST/update/?$rid=1", b'{"url":"x"}')
    bad3 = relay.build_publish(relay.c2d_topic(), b'not json')
    for p in (bad1, bad2, bad3, good):
        cw.write(p)
    await cw.drain()
    await wait(lambda: any(d.get("type") == "PUBLISH" for d in got))
    await asyncio.sleep(0.3)
    pubs_to_faucet = [d["payload"]["text"] for d in got if d["type"] == "PUBLISH"]
    check("only allowed cloud message reaches faucet", pubs_to_faucet == ['{ "state": "on" }'])
    check("3 blocked messages published to HA", sum(1 for s, _ in PUBS if s == "blocked") == 3)
    check("cloud 'on' sets valve open", ("valve", "open") in PUBS)

    # 5. bad HA input doesn't crash; values clamped
    await B.command("dispense_amount", "999999")
    check("dispense amount clamped", B.dispense_ml == relay.DISPENSE_MAX)
    await B.command("preheat_temp", "20")
    check("preheat clamped", B.preheat_f == relay.PREHEAT_MIN)
    try:
        await B.command("dispense", "abc")
        check("bad dispense raises (logged by task callback)", False)
    except ValueError:
        check("bad dispense raises (logged by task callback)", True)
    n0 = len(got)
    await B.command("raw", '{"x":1}')
    await asyncio.sleep(0.2)
    check("raw disabled by default", len(got) == n0)
    await B.command("dispense", "5")
    await wait(lambda: len(got) > n0)
    check("dispense below min clamped to 30", got[-1]["payload"]["text"] == '{ "dispense": "30" }')

    # 6. hand wash with session replaced during the wait: off must reach the NEW session
    PUBS.clear()
    hw = asyncio.create_task(B.command("hand_wash", "PRESS"))
    await wait(lambda: any(d["type"] == "PUBLISH" and "on" in d["payload"]["text"] for d in got[n0 + 1:]))
    r2, w2, got2, t2 = await faucet()      # faucet reconnects mid hand-wash
    await wait(lambda: B.session is not s1)
    check("new connection replaces old session", B.session is not s1 and s1.reason and "replaced" in s1.reason)
    check("old faucet connection closed", await wait(lambda: t.done()))
    await asyncio.sleep(1.5)               # hand wash timer fires; new session not ready yet
    check("off not yet sent (new session not subscribed)", not any(d["type"] == "PUBLISH" for d in got2))
    w2.write(subscribe_pkt(2, f"devices/{DEV}/messages/devicebound/#"))
    await w2.drain()
    ok = await wait(lambda: any(d["type"] == "PUBLISH" and '"off"' in d["payload"]["text"] for d in got2), 6)
    check("hand-wash off delivered to new session", ok)
    check("valve closed published", ("valve", "closed") in PUBS)
    await hw

    # 7. boot message resets valve
    PUBS.clear()
    boot = relay.build_publish(f"devices/{DEV}/messages/events/",
                               b'{ "status": "ok","mcuVer": {"FirmMajor": 2},"Outage": {"Duration": 61}}')
    w2.write(boot)
    await w2.drain()
    check("boot message resets valve to closed", await wait(lambda: ("valve", "closed") in PUBS))

    # 8. duplicate usage report counted once
    rep = relay.build_publish(f"devices/{DEV}/messages/events/", b'{"usage": "1000","valveOnTime": "10"}')
    before = B.totals["water_l"]
    w2.write(rep + rep)
    await w2.drain()
    await asyncio.sleep(0.5)
    check("duplicate usage report counted once", round(B.totals["water_l"] - before, 3) == 1.0)

    # 9. cloud hangs up: reason logged
    PUBS.clear()
    cloud_conns[-1][1].close()
    check("session ends when cloud closes", await wait(lambda: t2.done() or B.session is None))
    await asyncio.sleep(0.2)
    ends = [p for s, p in PUBS if s == "session_end"]
    check("close reason = cloud closed", ends and "Delta cloud closed" in ends[-1]["reason"])

    # 10. IP allowlist
    relay.FAUCET_IPS = {"192.0.2.50"}  # documentation-range address
    n_cloud = len(cloud_conns)
    r, w, got, t = await faucet()
    await wait(lambda: t.done(), 3)
    check("IP not in allowlist rejected", t.done() and len(cloud_conns) == n_cloud)

    rsrv.close(); csrv.close()
    print("ALL PASS" if not check.failed else "SOME FAILED")
    FM.stop()


asyncio.run(main())
sys.exit(1 if check.failed else 0)
