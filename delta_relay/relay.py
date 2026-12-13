#!/usr/bin/env python3
"""Delta faucet local relay + Home Assistant MQTT bridge.

The faucet (Gen 1 VoiceIQ, ZentriOS module) connects with MQTT-over-TLS to Azure
IoT Hub touch2Ovoice-IoTHub.azure-devices.net:8883. A LAN DNS record sends it
here instead; it trusts our CA because bc2025.crt on the faucet holds our CA.

Modes (MODE env):
  hybrid (default)  relay to the real hub with the faucet's X.509 cert so the
                    Delta app/Alexa keep working; if the hub is unreachable,
                    fall back to local emulation.
  local             never contact Delta: emulate the hub's MQTT replies here.

In both modes:
  * every MQTT packet is decoded and appended to capture.jsonl (rotated);
  * the faucet's messages are published to the local MQTT broker;
  * commands from HA (MQTT) are injected into the faucet's session, exactly
    as Delta's cloud sends them (cloud-to-device on .../messages/devicebound/);
  * HA entities are created with MQTT discovery.

Setup (v0.5): with faucet_ip set, the add-on configures the faucet itself on start
(see provision.py): copies the faucet's certificate, creates this install's CA,
installs DigiCert G2 + that CA on the faucet, and checks the DNS override.

Hardening:
  * only the faucet may use the relay: optional IP allowlist, and the first
    packet must be a CONNECT with the faucet's client ID before we go upstream;
  * cloud -> faucet messages are allowlisted (state/dispense/preheat); anything
    else (direct methods, unknown commands, e.g. a firmware update trigger) is
    dropped, logged and published to HA;
  * a new faucet connection closes the old session; close reasons are logged;
  * hand wash "off" (and any "off" sent while the faucet is reconnecting) is
    retried until delivered or the faucet's 4-minute auto-shutoff has passed.

Learned command payloads (cloud -> faucet, QoS 0, JSON):
  {"state": "on"} / {"state": "off"}       water on / off
  {"dispense": "<ml>"}                     dispense volume
  {"preheat": "95"}                        warm up to 95 °F (app "Warm Up")
  hand wash  = state on, then off after ~5 s (as Delta's cloud does it)
"""
from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import json
import os
import random
import shutil
import socket
import ssl
import struct
import sys
import time

VERSION = "0.5.0"

# HA add-on: settings come from /data/options.json (env vars still win, for running elsewhere)
try:
    with open("/data/options.json") as _f:
        for _k, _v in json.load(_f).items():
            if _v not in (None, ""):
                os.environ.setdefault(_k.upper(), str(_v))
except (OSError, ValueError):
    pass

import provision  # noqa: E402

try:
    import paho.mqtt.client as paho
except ImportError:  # bridge is optional
    paho = None


def env_bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


DIR = os.environ.get("RELAY_DIR", "/share/delta_relay")      # logs, packet capture, water totals
_CERT_DIR = os.environ.get("CERT_DIR", "/data/certs")          # keys: private to the add-on
# installs set up by hand before v0.5 kept the certificates in RELAY_DIR
CERT_DIR = (DIR if not os.path.exists(os.path.join(_CERT_DIR, "server.pem"))
            and os.path.exists(os.path.join(DIR, "server.pem")) else _CERT_DIR)
DEVICE_CERT = os.path.join(CERT_DIR, "device-cert.pem")
DEVICE_KEY = os.path.join(CERT_DIR, "device-key.pem")


def cert_cn(path: str) -> str | None:
    """Common name of the faucet's own certificate (= its device ID)."""
    try:
        for rdn in ssl._ssl._test_decode_cert(path)["subject"]:  # noqa: SLF001
            for k, v in rdn:
                if k == "commonName":
                    return v
    except Exception:  # noqa: BLE001
        pass
    return None


DEVICE_ID = os.environ.get("DEVICE_ID") or cert_cn(DEVICE_CERT)
DEVICE_NAME = os.environ.get("DEVICE_NAME", "Delta Faucet")
HUB = os.environ.get("HUB_HOST", "touch2Ovoice-IoTHub.azure-devices.net")
HUB_PORT = 8883
FALLBACK_IP = os.environ.get("HUB_FALLBACK_IP", "20.44.8.224")
PUBLIC_DNS = ("1.1.1.1", "8.8.8.8")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "8883"))
MODE = os.environ.get("MODE", "hybrid")
_FAUCET_IP_LIST = [ip.strip() for ip in os.environ.get("FAUCET_IP", "").split(",") if ip.strip()]
FAUCET_IPS = set(_FAUCET_IP_LIST)
SETUP_IP = _FAUCET_IP_LIST[0] if _FAUCET_IP_LIST else None
AUTO_SETUP = env_bool("AUTO_SETUP", True)
ALLOW_RAW = env_bool("ALLOW_RAW", False)
BLOCK_UNKNOWN_CLOUD = env_bool("BLOCK_UNKNOWN_CLOUD_MESSAGES", True)
CLOUD_ALLOWED_KEYS = {"state", "dispense", "preheat"}
CAPTURE = os.path.join(DIR, "capture.jsonl")
CAPTURE_MAX = 10 * 1024 * 1024      # rotate capture.jsonl at 10 MB (one .1 kept)
TOTALS = os.path.join(DIR, "totals.json")   # running water/valve totals (survive restarts)
HUB_IP_CACHE = os.path.join(DIR, "hub_ip.txt")
IDLE_TIMEOUT = 90          # faucet pings every 55 s
CONNECT_TIMEOUT = 30       # faucet must send CONNECT this soon after TLS
HANDWASH_SECONDS = float(os.environ.get("HANDWASH_SECONDS", "5"))
OFF_RETRY_SECONDS = 240    # faucet's own auto-shutoff is 4 min; no point retrying "off" longer
DISPENSE_MIN, DISPENSE_MAX = 30, 15000
PREHEAT_MIN, PREHEAT_MAX = 80, 120
LOG_PAYLOAD_CHARS = 2000

MQTT_HOST = os.environ.get("MQTT_HOST")
MQTT_PORT = int(os.environ.get("MQTT_PORT", "1883"))
MQTT_USER = os.environ.get("MQTT_USER")
MQTT_PASS = os.environ.get("MQTT_PASS")
BASE = f"delta_faucet/{DEVICE_ID}"
C2D_PREFIX = f"devices/{DEVICE_ID}/messages/devicebound/"


def configure(device_id: str) -> None:
    global DEVICE_ID, BASE, C2D_PREFIX
    DEVICE_ID = device_id
    BASE = f"delta_faucet/{device_id}"
    C2D_PREFIX = f"devices/{device_id}/messages/devicebound/"
C2D_TTL = 10  # seconds; Delta's cloud always sets $.exp = send time + 10 s


def c2d_topic() -> str:
    """Cloud-to-device topic exactly as Azure sends it, including the property
    bag. The faucet ignores commands on the bare topic (no $.exp)."""
    exp = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=C2D_TTL)
    stamp = exp.strftime("%Y-%m-%dT%H%%3A%M%%3A%S.") + f"{exp.microsecond // 1000:03d}0000Z"
    return (f"{C2D_PREFIX}%24.to=%2Fdevices%2F{DEVICE_ID}%2Fmessages%2FdeviceBound"
            f"&%24.exp={stamp}")


PKT = {1: "CONNECT", 2: "CONNACK", 3: "PUBLISH", 4: "PUBACK", 5: "PUBREC", 6: "PUBREL",
       7: "PUBCOMP", 8: "SUBSCRIBE", 9: "SUBACK", 10: "UNSUBSCRIBE", 11: "UNSUBACK",
       12: "PINGREQ", 13: "PINGRESP", 14: "DISCONNECT"}


def now() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="milliseconds")


def log(msg: str) -> None:
    print(f"{now()} {msg}", flush=True)


def record(entry: dict) -> None:
    try:
        if os.path.getsize(CAPTURE) > CAPTURE_MAX:
            os.replace(CAPTURE, CAPTURE + ".1")
    except OSError:
        pass
    try:
        with open(CAPTURE, "a") as f:
            f.write(json.dumps({"ts": now(), **entry}) + "\n")
    except OSError as e:
        log(f"could not write capture: {e!r}")


# ---------------------------------------------------------------- DNS bypass
def resolve_public(name: str) -> str:
    """A-record lookup to a public resolver; ignore LAN-rewritten answers.
    Falls back to the last good answer, then to HUB_FALLBACK_IP."""
    qid = random.randint(0, 0xFFFF)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    q += struct.pack(">HH", 1, 1)
    for server in PUBLIC_DNS:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(3)
            s.sendto(q, (server, 53))
            r, _ = s.recvfrom(2048)
            if struct.unpack(">H", r[:2])[0] != qid:
                continue
            an = struct.unpack(">H", r[6:8])[0]
            i = len(q)
            for _ in range(an):
                if r[i] & 0xC0 == 0xC0:
                    i += 2
                else:
                    while r[i]:
                        i += r[i] + 1
                    i += 1
                rtype, _, _, rdlen = struct.unpack(">HHIH", r[i:i + 10])
                i += 10
                if rtype == 1 and rdlen == 4:
                    ip = socket.inet_ntoa(r[i:i + 4])
                    if ipaddress.ip_address(ip).is_private:
                        break  # the LAN gateway intercepted the query
                    try:
                        with open(HUB_IP_CACHE, "w") as f:
                            f.write(ip)
                    except OSError:
                        pass
                    return ip
                i += rdlen
        except Exception as e:  # noqa: BLE001
            log(f"DNS via {server} failed: {e}")
        finally:
            s.close()
    try:
        with open(HUB_IP_CACHE) as f:
            cached = f.read().strip()
        ipaddress.ip_address(cached)
        return cached
    except (OSError, ValueError):
        return FALLBACK_IP


# ---------------------------------------------------------------- MQTT codec
def enc_len(n: int) -> bytes:
    out = bytearray()
    while True:
        b, n = n % 128, n // 128
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def enc_str(s: str) -> bytes:
    b = s.encode()
    return struct.pack(">H", len(b)) + b


def build_publish(topic: str, payload: bytes) -> bytes:
    body = enc_str(topic) + payload
    return bytes([0x30]) + enc_len(len(body)) + body


def payload_repr(b: bytes) -> dict:
    out: dict = {"len": len(b), "hex": b.hex()}
    try:
        t = b.decode("utf-8")
        out["text"] = t
        try:
            out["json"] = json.loads(t)
        except ValueError:
            pass
    except UnicodeDecodeError:
        pass
    return out


def _str(b: bytes, i: int) -> tuple[str, int]:
    n = struct.unpack(">H", b[i:i + 2])[0]
    return b[i + 2:i + 2 + n].decode("utf-8", "replace"), i + 2 + n


def decode(first: int, body: bytes) -> dict:
    ptype, flags = first >> 4, first & 0x0F
    d: dict = {"type": PKT.get(ptype, f"T{ptype}")}
    try:
        if ptype == 1:
            _, i = _str(body, 0)
            level, cflags = body[i], body[i + 1]
            keepalive = struct.unpack(">H", body[i + 2:i + 4])[0]
            i += 4
            d["client_id"], i = _str(body, i)
            if cflags & 0x04:
                d["will_topic"], i = _str(body, i)
                _, i = _str(body, i)
            if cflags & 0x80:
                d["username"], i = _str(body, i)
            if cflags & 0x40:
                d["password"] = "<redacted>"
            d.update(level=level, keepalive=keepalive)
        elif ptype == 2:
            d["return_code"] = body[1] if len(body) > 1 else None
        elif ptype == 3:
            qos = (flags >> 1) & 3
            d["topic"], i = _str(body, 0)
            d.update(qos=qos, retain=bool(flags & 1), dup=bool(flags & 8))
            if qos:
                d["packet_id"] = struct.unpack(">H", body[i:i + 2])[0]
                i += 2
            d["payload"] = payload_repr(body[i:])
        elif ptype in (8, 10):
            d["packet_id"] = struct.unpack(">H", body[:2])[0]
            i, topics = 2, []
            while i < len(body):
                t, i = _str(body, i)
                if ptype == 8:
                    t = f"{t} (qos {body[i]})"
                    i += 1
                topics.append(t)
            d["topics"] = topics
        elif ptype in (4, 5, 6, 7, 9, 11):
            d["packet_id"] = struct.unpack(">H", body[:2])[0]
            if ptype == 9:
                d["granted"] = list(body[2:])
    except Exception as e:  # noqa: BLE001
        d["decode_error"] = str(e)
        d["raw_hex"] = body.hex()
    return d


class Framer:
    """Splits a byte stream into whole MQTT packets (so injected packets never
    land in the middle of a forwarded one)."""

    def __init__(self) -> None:
        self.buf = bytearray()

    def feed(self, data: bytes) -> list[bytes]:
        self.buf += data
        out = []
        while len(self.buf) >= 2:
            mult, length, i = 1, 0, 1
            while True:
                if i >= len(self.buf):
                    return out
                byte = self.buf[i]
                length += (byte & 0x7F) * mult
                mult *= 128
                i += 1
                if not byte & 0x80:
                    break
                if i > 4:
                    raise ValueError("bad MQTT remaining length")
            if len(self.buf) < i + length:
                return out
            out.append(bytes(self.buf[:i + length]))
            del self.buf[:i + length]
        return out


def split(pkt: bytes) -> tuple[int, bytes]:
    i = 1
    while pkt[i] & 0x80:
        i += 1
    return pkt[0], pkt[i + 1:]


def cloud_message_allowed(d: dict) -> bool:
    """Allowlist for cloud -> faucet PUBLISHes: only the commands we have seen
    Delta's cloud send. Blocks direct methods and anything new (e.g. an update)."""
    if not d.get("topic", "").startswith(C2D_PREFIX):
        return False
    j = d.get("payload", {}).get("json")
    return isinstance(j, dict) and bool(j) and set(j) <= CLOUD_ALLOWED_KEYS


# ---------------------------------------------------------------- HA bridge
class Bridge:
    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.session: Session | None = None
        self.client = None
        self.dispense_ml = 237.0
        self.preheat_f = 95
        self.off_task: asyncio.Task | None = None
        self.setup_status: dict | None = None
        self.last_usage: tuple[str, float] | None = None
        try:
            with open(TOTALS) as f:
                self.totals = json.load(f)
        except (OSError, ValueError):
            self.totals = {"water_l": 0.0, "valve_on_s": 0, "reports": 0}

    # --- hourly usage report from the faucet: counters cover the last hour, then reset
    def usage_report(self, j: dict) -> None:
        key = json.dumps(j, sort_keys=True)
        if self.last_usage and self.last_usage[0] == key and time.monotonic() - self.last_usage[1] < 600:
            log("duplicate usage report ignored")
            return
        self.last_usage = (key, time.monotonic())

        def num(k):
            try:
                return max(0.0, float(j.get(k, 0)))
            except (TypeError, ValueError):
                return 0.0
        t = self.totals
        t["water_l"] = round(t["water_l"] + num("usage") / 1000.0, 3)
        t["valve_on_s"] = int(t["valve_on_s"] + num("valveOnTime"))
        t["reports"] += 1
        t["last_report"] = now()
        try:
            with open(TOTALS + ".tmp", "w") as f:
                json.dump(t, f)
            os.replace(TOTALS + ".tmp", TOTALS)
        except OSError as e:
            log(f"could not save totals: {e!r}")
        self.pub("usage", j, retain=True)
        self.pub("totals", t, retain=True)

    def take_over(self, s: "Session") -> None:
        old = self.session
        if old is not None and old is not s:
            log(f"[{old.n}] replaced by new connection [{s.n}]")
            old.close(f"replaced by new connection [{s.n}]")
        self.session = s
        self.pub("connected", "ON", retain=True)

    # --- outbound to HA
    def pub(self, sub: str, payload, retain: bool = False) -> None:
        if self.client:
            if not isinstance(payload, (str, bytes)):
                payload = json.dumps(payload)
            self.client.publish(f"{BASE}/{sub}", payload, qos=0, retain=retain)

    def start(self) -> None:
        if not (paho and MQTT_HOST):
            log("MQTT bridge disabled (no paho-mqtt or MQTT_HOST)")
            return
        c = paho.Client(paho.CallbackAPIVersion.VERSION2, client_id=f"delta_relay_{DEVICE_ID}")
        if MQTT_USER:
            c.username_pw_set(MQTT_USER, MQTT_PASS)
        c.will_set(f"{BASE}/relay", "offline", retain=True)
        c.on_connect = self._on_connect
        c.on_message = self._on_message
        c.reconnect_delay_set(2, 60)
        c.connect_async(MQTT_HOST, MQTT_PORT, keepalive=60)
        c.loop_start()
        self.client = c

    def _on_connect(self, c, _ud, _flags, rc, _props=None) -> None:
        log(f"MQTT bridge connected to {MQTT_HOST}: {rc}")
        if rc != 0:
            return
        c.subscribe(f"{BASE}/cmd/#")
        c.publish(f"{BASE}/relay", "online", retain=True)
        self._discovery()
        self.pub("connected", "ON" if self.session else "OFF", retain=True)
        self.pub("cloud", "ON" if (self.session and not self.session.local) else "OFF", retain=True)
        self.pub("dispense_ml", str(int(self.dispense_ml)), retain=True)
        self.pub("preheat_f", str(self.preheat_f), retain=True)
        self.pub("totals", self.totals, retain=True)
        if self.setup_status:
            self.pub("setup", self.setup_status, retain=True)

    def _on_message(self, _c, _ud, msg) -> None:
        cmd = msg.topic.rsplit("/", 1)[-1]
        val = msg.payload.decode(errors="replace").strip()
        self.loop.call_soon_threadsafe(self._spawn, self.command(cmd, val))

    def _spawn(self, coro) -> None:
        asyncio.ensure_future(coro).add_done_callback(self._task_done)

    @staticmethod
    def _task_done(t: asyncio.Task) -> None:
        if not t.cancelled() and t.exception():
            log(f"command failed: {t.exception()!r}")

    # --- water off: must not be lost
    def turn_off(self, reason: str) -> None:
        """Send state off now, or as soon as a faucet session is ready, for up
        to OFF_RETRY_SECONDS. Replaces any pending off."""
        if self.off_task and not self.off_task.done():
            self.off_task.cancel()
        self.off_task = asyncio.ensure_future(self._deliver_off(reason))
        self.off_task.add_done_callback(self._task_done)

    async def _deliver_off(self, reason: str) -> None:
        deadline = time.monotonic() + OFF_RETRY_SECONDS
        warned = False
        while time.monotonic() < deadline:
            s = self.session
            if s and s.ready.is_set():
                try:
                    await s.inject({"state": "off"})
                    self.pub("valve", "closed", retain=True)
                    if warned:
                        log(f"water off delivered after retry ({reason})")
                    return
                except Exception as e:  # noqa: BLE001
                    log(f"water off failed ({e!r}); retrying")
            elif not warned:
                log(f"no faucet session; will keep trying water off ({reason})")
                warned = True
            await asyncio.sleep(2)
        log(f"gave up on water off ({reason}); faucet auto-shutoff applies")

    # --- commands from HA
    async def command(self, cmd: str, val: str) -> None:
        log(f"HA command {cmd}={val[:100]!r}")
        if cmd == "preheat_temp":
            self.preheat_f = int(min(PREHEAT_MAX, max(PREHEAT_MIN, float(val))))
            self.pub("preheat_f", str(self.preheat_f), retain=True)
            return
        if cmd == "dispense_amount":
            self.dispense_ml = min(DISPENSE_MAX, max(DISPENSE_MIN, float(val)))
            self.pub("dispense_ml", str(int(self.dispense_ml)), retain=True)
            return
        if cmd == "state" and val == "off":
            self.turn_off("HA off")
            return
        if cmd == "setup":
            await self.run_setup()
            return
        if cmd == "reboot_module":
            if SETUP_IP:
                log(f"restarting the faucet's Wi-Fi module at {SETUP_IP}")
                await self.loop.run_in_executor(None, provision.reboot_module, SETUP_IP)
            return
        if cmd == "raw" and not ALLOW_RAW:
            log("cmd/raw is disabled (allow_raw option); ignored")
            return
        s = self.session
        if not s or not s.ready.is_set():
            log("no faucet session; command dropped")
            return
        if cmd == "state" and val == "on":
            if self.off_task and not self.off_task.done():
                self.off_task.cancel()
            await s.inject({"state": "on"})
            self.pub("valve", "open", retain=True)
        elif cmd == "dispense":
            ml = float(val) if val and val != "PRESS" else self.dispense_ml
            ml = min(DISPENSE_MAX, max(DISPENSE_MIN, ml))
            await s.inject({"dispense": str(round(ml))})
        elif cmd == "hand_wash":
            await s.inject({"state": "on"})
            self.pub("valve", "open", retain=True)
            await asyncio.sleep(HANDWASH_SECONDS)
            self.turn_off("hand wash")
        elif cmd == "preheat":
            await s.inject({"preheat": str(self.preheat_f)})
        elif cmd == "raw":
            await s.inject_raw(val.encode())
        else:
            log(f"unknown or invalid command {cmd}={val[:100]!r}")

    async def run_setup(self) -> None:
        if not SETUP_IP:
            log("faucet_ip not set; setup skipped")
            return
        try:
            st = await self.loop.run_in_executor(
                None, lambda: provision.setup_faucet(SETUP_IP, CERT_DIR, log))
        except Exception as e:  # noqa: BLE001
            st = {"state": "error", "error": str(e), "faucet_ip": SETUP_IP}
            log(f"setup failed: {e}")
        st["time"] = now()
        self.setup_status = st
        self.pub("setup", st, retain=True)

    def _discovery(self) -> None:
        dev = {"identifiers": [f"delta_local_{DEVICE_ID}"], "name": DEVICE_NAME,
               "manufacturer": "Delta", "model": "VoiceIQ Gen 1 (DELTA1-VOICE)",
               "sw_version": f"relay {VERSION}"}
        avail = [{"topic": f"{BASE}/relay"}]
        uid = f"delta_local_{DEVICE_ID}"
        ents = {
            ("valve", "water"): {
                "name": "Water", "command_topic": f"{BASE}/cmd/state",
                "payload_open": "on", "payload_close": "off",
                "state_topic": f"{BASE}/valve", "state_open": "open", "state_closed": "closed",
                "optimistic": False, "device_class": "water"},
            ("button", "hand_wash"): {
                "name": "Hand wash", "command_topic": f"{BASE}/cmd/hand_wash", "icon": "mdi:hand-wash"},
            ("button", "dispense"): {
                "name": "Dispense", "command_topic": f"{BASE}/cmd/dispense", "icon": "mdi:cup-water"},
            ("number", "dispense_ml"): {
                "name": "Dispense amount", "command_topic": f"{BASE}/cmd/dispense_amount",
                "state_topic": f"{BASE}/dispense_ml", "min": DISPENSE_MIN, "max": DISPENSE_MAX,
                "step": 1, "mode": "box", "unit_of_measurement": "mL", "icon": "mdi:cup-water"},
            ("button", "warm_up"): {
                "name": "Warm up", "command_topic": f"{BASE}/cmd/preheat", "icon": "mdi:thermometer-water"},
            ("number", "warm_up_temp"): {
                "name": "Warm up temperature", "command_topic": f"{BASE}/cmd/preheat_temp",
                "state_topic": f"{BASE}/preheat_f", "min": PREHEAT_MIN, "max": PREHEAT_MAX,
                "step": 1, "mode": "box", "unit_of_measurement": "°F", "icon": "mdi:thermometer"},
            ("sensor", "last_event_time"): {
                "name": "Last event time", "state_topic": f"{BASE}/event_time",
                "device_class": "timestamp", "entity_category": "diagnostic"},
            ("binary_sensor", "connected"): {
                "name": "Connected", "state_topic": f"{BASE}/connected",
                "device_class": "connectivity", "entity_category": "diagnostic"},
            ("binary_sensor", "cloud"): {
                "name": "Delta cloud link", "state_topic": f"{BASE}/cloud",
                "device_class": "connectivity", "entity_category": "diagnostic"},
            ("sensor", "water_total"): {
                "name": "Water used", "state_topic": f"{BASE}/totals",
                "value_template": "{{ value_json.water_l }}", "unit_of_measurement": "L",
                "device_class": "water", "state_class": "total_increasing",
                "suggested_display_precision": 1},
            ("sensor", "water_last_hour"): {
                "name": "Water last hour", "state_topic": f"{BASE}/usage",
                "value_template": "{{ value_json.usage | float(0) }}", "unit_of_measurement": "mL",
                "state_class": "measurement", "icon": "mdi:water",
                "json_attributes_topic": f"{BASE}/usage"},
            ("sensor", "valve_on_last_hour"): {
                "name": "Water running time last hour", "state_topic": f"{BASE}/usage",
                "value_template": "{{ value_json.valveOnTime | int(0) }}", "unit_of_measurement": "s",
                "device_class": "duration", "state_class": "measurement"},
            ("sensor", "valve_on_total"): {
                "name": "Water running time", "state_topic": f"{BASE}/totals",
                "value_template": "{{ value_json.valve_on_s }}", "unit_of_measurement": "s",
                "device_class": "duration", "state_class": "total_increasing"},
            ("sensor", "supply_voltage"): {
                "name": "Supply voltage", "state_topic": f"{BASE}/usage",
                "value_template": "{{ (value_json.voltageMeasuredMV | float(0)) / 1000 }}",
                "unit_of_measurement": "V", "device_class": "voltage", "state_class": "measurement",
                "suggested_display_precision": 2, "entity_category": "diagnostic"},
            ("sensor", "wifi_signal"): {
                "name": "Wi-Fi signal", "state_topic": f"{BASE}/usage",
                "value_template": "{{ value_json.RSSI | int(0) }}", "unit_of_measurement": "dBm",
                "device_class": "signal_strength", "state_class": "measurement",
                "entity_category": "diagnostic"},
            ("sensor", "last_event"): {
                "name": "Last event", "state_topic": f"{BASE}/event",
                "value_template": "{{ value_json.status if value_json.status is defined else (value_json.keys() | first) }}",
                "json_attributes_topic": f"{BASE}/event", "entity_category": "diagnostic"},
            ("sensor", "blocked_cloud_message"): {
                "name": "Blocked cloud message", "state_topic": f"{BASE}/blocked",
                "value_template": "{{ value_json.time }}", "device_class": "timestamp",
                "json_attributes_topic": f"{BASE}/blocked", "icon": "mdi:shield-alert",
                "entity_category": "diagnostic"},
            ("sensor", "session_end_reason"): {
                "name": "Last disconnect reason", "state_topic": f"{BASE}/session_end",
                "value_template": "{{ value_json.reason[:255] }}",
                "json_attributes_topic": f"{BASE}/session_end", "entity_category": "diagnostic"},
        }
        if SETUP_IP:
            ents.update({
                ("sensor", "setup_status"): {
                    "name": "Setup status", "state_topic": f"{BASE}/setup",
                    "value_template": "{{ value_json.state }}", "json_attributes_topic": f"{BASE}/setup",
                    "icon": "mdi:cog-outline", "entity_category": "diagnostic"},
                ("button", "rerun_setup"): {
                    "name": "Re-run setup", "command_topic": f"{BASE}/cmd/setup",
                    "icon": "mdi:cog-refresh", "entity_category": "config"},
                ("button", "restart_module"): {
                    "name": "Restart faucet Wi-Fi module", "command_topic": f"{BASE}/cmd/reboot_module",
                    "device_class": "restart", "entity_category": "config"},
            })
        for (comp, key), cfg in ents.items():
            cfg.update(unique_id=f"{uid}_{key}", device=dev, availability=avail)
            self.client.publish(f"homeassistant/{comp}/{uid}/{key}/config", json.dumps(cfg), retain=True)


# ---------------------------------------------------------------- session
class Rejected(Exception):
    pass


class Session:
    def __init__(self, n: int, d_reader, d_writer, bridge: Bridge) -> None:
        self.n, self.dr, self.dw, self.bridge = n, d_reader, d_writer, bridge
        self.ur = self.uw = None
        self.local = MODE == "local"
        self.ready = asyncio.Event()      # faucet has subscribed: commands can be delivered
        self.reason: str | None = None
        self.started = time.monotonic()

    def log_pkt(self, direction: str, pkt: bytes, injected: bool = False, note: str = "") -> dict:
        first, body = split(pkt)
        d = decode(first, body)
        record({"conn": self.n, "dir": direction, "injected": injected, **({"note": note} if note else {}), **d})
        if d["type"] not in ("PINGREQ", "PINGRESP"):
            s = {k: v for k, v in d.items() if k != "payload"}
            if "payload" in d:
                s["payload"] = d["payload"].get("text", d["payload"]["hex"])[:LOG_PAYLOAD_CHARS]
            tag = " (HA)" if injected else ""
            log(f"[{self.n}] {direction}{tag}{' ' + note if note else ''} {json.dumps(s)}")
        return d

    def close(self, reason: str) -> None:
        self.reason = self.reason or reason
        for w in (self.uw, self.dw):
            try:
                if w:
                    w.close()
            except Exception:  # noqa: BLE001
                pass

    async def to_faucet(self, pkt: bytes) -> None:
        self.dw.write(pkt)
        await self.dw.drain()

    async def inject(self, obj: dict) -> None:
        await self.inject_raw(json.dumps(obj, separators=(", ", ": ")).replace("{", "{ ").replace("}", " }").encode())

    async def inject_raw(self, payload: bytes) -> None:
        pkt = build_publish(c2d_topic(), payload)
        self.log_pkt("cloud->faucet", pkt, injected=True)
        await self.to_faucet(pkt)

    async def first_packets(self, fr: Framer) -> list[bytes]:
        """Wait for the faucet's CONNECT and check it is our faucet before
        anything goes upstream with the faucet's credentials."""
        pkts: list[bytes] = []
        deadline = time.monotonic() + CONNECT_TIMEOUT
        while not pkts:
            left = deadline - time.monotonic()
            if left <= 0:
                raise Rejected(f"no CONNECT within {CONNECT_TIMEOUT}s")
            try:
                data = await asyncio.wait_for(self.dr.read(65536), left)
            except asyncio.TimeoutError:
                raise Rejected(f"no CONNECT within {CONNECT_TIMEOUT}s") from None
            if not data:
                raise Rejected("closed before CONNECT")
            pkts = fr.feed(data)
        first, body = split(pkts[0])
        d = decode(first, body)
        if d["type"] != "CONNECT":
            raise Rejected(f"first packet was {d['type']}, not CONNECT")
        if d.get("client_id") != DEVICE_ID:
            raise Rejected(f"CONNECT from unknown client id {d.get('client_id')!r}")
        return pkts

    async def connect_upstream(self) -> bool:
        if self.local:
            return False
        try:
            ip = await asyncio.get_running_loop().run_in_executor(None, resolve_public, HUB)
            self.ur, self.uw = await asyncio.wait_for(
                asyncio.open_connection(ip, HUB_PORT, ssl=UP_CTX, server_hostname=HUB), 15)
            log(f"[{self.n}] upstream connected to {HUB} ({ip})")
            return True
        except Exception as e:  # noqa: BLE001
            log(f"[{self.n}] upstream unavailable ({e!r}); emulating hub locally")
            self.local = True
            return False

    def emulate(self, d: dict, pkt: bytes) -> bytes | None:
        """Hub replies when running without Delta's cloud."""
        t = d["type"]
        if t == "CONNECT":
            return bytes([0x20, 2, 0, 0])
        if t == "SUBSCRIBE":
            n = len(d.get("topics", []))
            body = struct.pack(">H", d["packet_id"]) + bytes([0] * n)
            return bytes([0x90]) + enc_len(len(body)) + body
        if t == "PINGREQ":
            return bytes([0xD0, 0])
        if t == "PUBLISH" and d.get("qos"):
            return bytes([0x40, 2]) + struct.pack(">H", d["packet_id"])
        return None

    async def handle_faucet_pkt(self, pkt: bytes) -> None:
        d = self.log_pkt("faucet->cloud", pkt)
        if d["type"] == "SUBSCRIBE" and any(t.startswith(C2D_PREFIX) for t in d.get("topics", [])):
            self.ready.set()
        if d["type"] == "PUBLISH":
            p = d["payload"]
            j = p.get("json")
            self.bridge.pub("event", j if isinstance(j, dict) else {"raw": p.get("text", p["hex"])}, retain=True)
            self.bridge.pub("event_time", now(), retain=True)
            if isinstance(j, dict) and "usage" in j:
                self.bridge.usage_report(j)
            if isinstance(j, dict) and "status" in j and "mcuVer" in j:
                # boot message: the controller just started, so the valve is closed
                self.bridge.pub("valve", "closed", retain=True)
        if self.local:
            reply = self.emulate(d, pkt)
            if reply:
                self.log_pkt("cloud->faucet", reply, injected=True)
                await self.to_faucet(reply)
        else:
            self.uw.write(pkt)
            await self.uw.drain()

    async def faucet_loop(self, fr: Framer, pending: list[bytes]) -> None:
        for pkt in pending:
            await self.handle_faucet_pkt(pkt)
        while True:
            try:
                data = await asyncio.wait_for(self.dr.read(65536), IDLE_TIMEOUT)
            except asyncio.TimeoutError:
                self.reason = self.reason or f"faucet silent for {IDLE_TIMEOUT}s"
                return
            if not data:
                self.reason = self.reason or "faucet closed the connection"
                return
            for pkt in fr.feed(data):
                await self.handle_faucet_pkt(pkt)

    async def cloud_loop(self) -> None:
        fr = Framer()
        while data := await self.ur.read(65536):
            for pkt in fr.feed(data):
                first, body = split(pkt)
                d = decode(first, body)
                if d["type"] == "PUBLISH" and BLOCK_UNKNOWN_CLOUD and not cloud_message_allowed(d):
                    self.log_pkt("cloud->faucet", pkt, note="BLOCKED")
                    p = d.get("payload", {})
                    self.bridge.pub("blocked", {
                        "time": now(), "topic": d.get("topic"),
                        "payload": p.get("text", p.get("hex", ""))[:LOG_PAYLOAD_CHARS]}, retain=True)
                    continue
                self.log_pkt("cloud->faucet", pkt)
                if d["type"] == "PUBLISH":
                    j = d["payload"].get("json") or {}
                    if isinstance(j, dict) and j.get("state") in ("on", "off"):
                        self.bridge.pub("valve", "open" if j["state"] == "on" else "closed", retain=True)
                await self.to_faucet(pkt)
        self.reason = self.reason or "Delta cloud closed the connection"

    async def run(self) -> None:
        fr = Framer()
        pending = await self.first_packets(fr)
        self.bridge.take_over(self)   # only now, once the CONNECT has been checked
        up = await self.connect_upstream()
        self.bridge.pub("cloud", "ON" if up else "OFF", retain=True)
        tasks = [asyncio.create_task(self.faucet_loop(fr, pending))]
        if up:
            tasks.append(asyncio.create_task(self.cloud_loop()))
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in done:
            e = t.exception()
            if e:
                self.reason = self.reason or f"error: {e!r}"
        for t in tasks:
            t.cancel()
        self.close(self.reason or "unknown")


CONN = 0
BRIDGE: Bridge


async def handle(d_reader, d_writer) -> None:
    global CONN
    CONN += 1
    n = CONN
    peer = d_writer.get_extra_info("peername")
    peer_ip = peer[0] if peer else "?"
    if FAUCET_IPS and peer_ip not in FAUCET_IPS:
        log(f"[{n}] rejected connection from {peer} (not in faucet_ip)")
        record({"conn": n, "event": "rejected", "peer": str(peer), "reason": "ip"})
        d_writer.close()
        return
    tls = d_writer.get_extra_info("ssl_object")
    log(f"[{n}] faucet connected from {peer} ({tls.version() if tls else '?'})")
    record({"conn": n, "event": "device_connected", "peer": str(peer)})
    s = Session(n, d_reader, d_writer, BRIDGE)
    try:
        await s.run()
    except Rejected as e:
        s.reason = f"rejected: {e}"
        s.close(s.reason)
    except Exception as e:  # noqa: BLE001
        s.reason = s.reason or f"error: {e!r}"
        s.close(s.reason)
    finally:
        if BRIDGE.session is s:
            BRIDGE.session = None
            BRIDGE.pub("connected", "OFF", retain=True)
            BRIDGE.pub("cloud", "OFF", retain=True)
        dur = int(time.monotonic() - s.started)
        log(f"[{n}] session ended after {dur}s: {s.reason}")
        record({"conn": n, "event": "session_ended", "reason": s.reason, "duration_s": dur})
        if not (s.reason or "").startswith("rejected"):
            BRIDGE.pub("session_end", {"time": now(), "conn": n, "reason": s.reason,
                                       "duration_s": dur}, retain=True)


def initial_setup() -> dict | None:
    """Before the relay starts: set up the faucet (if faucet_ip is set) or at
    least make sure this install has its certificates. Retries until the
    faucet's own certificate is available, since the relay needs it."""
    if SETUP_IP and AUTO_SETUP:
        while True:
            try:
                st = provision.setup_faucet(SETUP_IP, CERT_DIR, log)
                st["time"] = now()
                log(f"setup: {st['state']} (CA file: {st.get('ca_file')}, "
                    f"hub resolves to {st.get('hub_resolves_to')})")
                return st
            except Exception as e:  # noqa: BLE001
                log(f"setup failed: {e}")
                if os.path.exists(DEVICE_CERT) and os.path.exists(os.path.join(CERT_DIR, "server.pem")):
                    return {"state": "error", "error": str(e), "faucet_ip": SETUP_IP, "time": now()}
                log("retrying in 60 s (the faucet must be reachable from Home Assistant)")
                time.sleep(60)
    provision.ensure_relay_certs(CERT_DIR, log)
    return None


UP_CTX: ssl.SSLContext


def main() -> None:
    global UP_CTX, BRIDGE
    os.makedirs(DIR, exist_ok=True)
    log(f"v{VERSION} starting; certificates in {CERT_DIR}")
    if CERT_DIR != DIR:   # manual setup: the faucet's cert/key may be dropped into RELAY_DIR
        os.makedirs(CERT_DIR, exist_ok=True)
        for name in ("device-cert.pem", "device-key.pem"):
            src, dst = os.path.join(DIR, name), os.path.join(CERT_DIR, name)
            if os.path.exists(src) and not os.path.exists(dst):
                shutil.copyfile(src, dst)
                os.chmod(dst, 0o600)
                log(f"imported {name} from {DIR}; you can delete it there now")
    setup_status = initial_setup()
    did = os.environ.get("DEVICE_ID") or cert_cn(DEVICE_CERT)
    if not did:
        sys.exit("faucet device ID unknown: set faucet_ip (automatic setup) or device_id, "
                 f"and put the faucet's certificate at {DEVICE_CERT}")
    configure(did)
    srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv.minimum_version = ssl.TLSVersion.TLSv1_2
    srv.set_ciphers("ECDHE+AESGCM:@SECLEVEL=1")   # faucet uses ECDHE-RSA-AES128-GCM-SHA256
    srv.load_cert_chain(os.path.join(CERT_DIR, "server.pem"), os.path.join(CERT_DIR, "server.key"))
    UP_CTX = ssl.create_default_context()
    if MODE != "local":
        UP_CTX.load_cert_chain(DEVICE_CERT, DEVICE_KEY)

    async def run():
        global BRIDGE
        BRIDGE = Bridge(asyncio.get_running_loop())
        BRIDGE.setup_status = setup_status
        BRIDGE.start()
        server = await asyncio.start_server(handle, "0.0.0.0", LISTEN_PORT, ssl=srv)
        log(f"v{VERSION} listening on :{LISTEN_PORT}, mode={MODE}, device={DEVICE_ID}, hub={HUB}, "
            f"faucet_ip={','.join(sorted(FAUCET_IPS)) or 'any'}, block_unknown_cloud={BLOCK_UNKNOWN_CLOUD}, "
            f"allow_raw={ALLOW_RAW}")
        async with server:
            await server.serve_forever()
    asyncio.run(run())


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
