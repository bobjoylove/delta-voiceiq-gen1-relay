# Delta VoiceIQ Gen 1 faucet: certificate fix and local Home Assistant control

**Unofficial.** Not affiliated with or endorsed by Delta Faucet Company. Use at your own risk.

This repository has two independent parts:

1. **[Certificate fix](#part-1-faucet-offline-since-may-2025-the-certificate-fix)**: a small script that brings a Gen 1 VoiceIQ faucet back online with Delta's cloud (app, Alexa). No Home Assistant needed.
2. **[Delta Faucet Relay add-on](#part-2-local-control-in-home-assistant)**: a Home Assistant add-on that controls the faucet over your LAN through MQTT. It also keeps the Delta app and Alexa working, and blocks unexpected messages from Delta's cloud, such as firmware updates.

**Applies to:** Delta VoiceIQ **Gen 1** faucets. Their Wi-Fi module reports `DELTA1-VOICE-…` and `ZentriOS-WL-1.5.x`. The firmware also contains Brizo branding, so some Brizo voice faucets may use the same hardware; this is untested.

---

## Part 1: Faucet offline since May 2025? The certificate fix

### Why it broke
- The faucet's Wi-Fi module trusts exactly one certificate authority, stored in a file on the module called `bc2025.crt`.
- From the factory that file holds **Baltimore CyberTrust Root**, which **expired on 2025-05-12**.
- Delta's cloud (an Azure IoT Hub) now uses a certificate that chains to **DigiCert Global Root G2**. The faucet can no longer verify it, so it can't connect.
- Symptoms:
  - The Delta app shows the faucet offline, or commands do nothing.
  - Alexa can't control it.
  - Home Assistant cloud integrations show stale data. Usage stays at 0.
- The faucet itself still works by touch.

### The fix
Replace `bc2025.crt` with DigiCert Global Root G2.

The module has an HTTP API on port 80 with no password, so this works from any computer on the same network as the faucet. Find the faucet's IP address in your router's client list.

**Option A: script** (Python 3.8+, no extra packages):
```sh
python3 tools/fix_certificate.py 192.168.1.50 --check   # report only
python3 tools/fix_certificate.py 192.168.1.50           # fix: backs up the old file, writes DigiCert G2, restarts the Wi-Fi module
```
- The faucet reconnects to Delta within a few minutes.
- The old file is saved next to the script as `bc2025-backup-<device id>.crt`. `--restore <file>` puts it back.

**Option B: three commands.** The faucet downloads the certificate from DigiCert itself:
```sh
F=192.168.1.50
curl -X POST http://$F/command -d '{"flags":0,"command":"hdo http://cacerts.digicert.com/DigiCertGlobalRootG2.crt dcg2.crt"}'
curl -X POST http://$F/command -d '{"flags":0,"command":"fde bc2025.crt"}'
curl -X POST http://$F/command -d '{"flags":0,"command":"fcp dcg2.crt bc2025.crt"}'
curl -X POST http://$F/command -d '{"flags":0,"command":"reboot"}'
```

**Why replace the file rather than point the module at a new one?** The faucet's controller resets the module's CA setting to `bc2025.crt` every time it starts. Only the file's contents can be changed.

---

## Part 2: Local control in Home Assistant

### What you get
A **Delta Faucet** device in Home Assistant with:

| Entity | What it does |
|---|---|
| Water (valve) | Water on/off. The state is a best guess: the faucet doesn't report manual use |
| Hand wash (button) | On, then off after 5 s. The "off" is retried if the faucet is reconnecting |
| Dispense amount (number), Dispense (button) | Dispense an exact amount (30–15000 mL). Below about 120 mL it's inaccurate |
| Warm up temperature (number), Warm up (button) | Run until the water reaches the set temperature (°F) |
| Water used (sensor) | Running total in L. It works in the **Energy dashboard** as a water source |
| Water last hour, Water running time last hour, Water running time | From the faucet's hourly usage report |
| Supply voltage, Wi-Fi signal | Diagnostics from the hourly report |
| Connected, Delta cloud link | Is the faucet connected to the relay? Is the relay connected to Delta? |
| Last disconnect reason, Last event, Last event time | Diagnostics |
| Blocked cloud message | When a message from Delta's cloud was blocked, and its contents |
| Setup status, Re-run setup, Restart faucet Wi-Fi module | Automatic setup |

The Delta app and Alexa keep working in the default **hybrid** mode.

### How it works
```
                    DNS override                             Delta's cloud (Azure IoT Hub)
faucet ──TLS:8883──▶ touch2Ovoice-IoTHub.azure-devices.net ──▶ touch2Ovoice-IoTHub.azure-devices.net
                    = Home Assistant (this add-on)            (logs in with the faucet's own certificate)
                              │ ▲
                     events   │ │ commands
                              ▼ │
                        Mosquitto (MQTT) ◀──▶ Home Assistant entities (MQTT discovery)
```
- The faucet's controller only acts on commands that arrive through its MQTT-over-TLS session to Delta's hub. The relay therefore **becomes that hub**:
  - A **DNS override** sends the faucet to the add-on.
  - The faucet trusts the add-on because the add-on installs **its own CA** in `bc2025.crt`, next to DigiCert G2.
- In **hybrid** mode the add-on passes everything through to Delta, logged in with the faucet's own certificate, and adds Home Assistant's commands into the session. If Delta is unreachable, it answers the faucet itself.
- In **local** mode it never contacts Delta. The Delta app and Alexa then stop working.
- DigiCert G2 stays in the bundle, so if the DNS override ever disappears, the faucet simply goes back to talking to Delta directly.

### Requirements
- Home Assistant OS or Supervised (add-ons).
- The **Mosquitto broker** add-on, with the MQTT integration set up.
- A **fixed IP address** for the faucet: a DHCP reservation on your router.
- A router or DNS server where you can add a **DNS override** (local DNS record) for one hostname. See [DNS override](#dns-override).
- Network access:
  - Home Assistant must reach the faucet on **port 80**, for setup.
  - The faucet must reach Home Assistant on **port 8883**.
  - Port 8883 on Home Assistant must be free. If the Mosquitto add-on maps its TLS port to 8883, unmap it in Mosquitto's Network settings.

### Install
1. **Create an MQTT user:** Settings → People → Users → Add user. For example `delta_relay`, not an administrator, local access only.
2. **Add this repository:** Settings → Add-ons → Add-on store → ⋮ → Repositories → `https://github.com/bobjoylove/delta-voiceiq-gen1-relay`.
3. **Install** "Delta Faucet Relay". In **Configuration**, set:
   - `faucet_ip`
   - `mqtt_user` and `mqtt_pass`
4. **Start** it, and look at the **Log** tab. On first start the add-on:
   1. reads the faucet's device ID;
   2. copies the faucet's certificate and key into its private storage;
   3. creates its own CA and installs **DigiCert G2 + that CA** as `bc2025.crt` on the faucet, backing up the original;
   4. checks the DNS override.

   Every step is skipped when already done, so restarts are safe.
5. **Add the [DNS override](#dns-override).**
6. In Home Assistant, press **Re-run setup** on the Delta Faucet device. "Setup status" should change to `ready`, and the faucet's Wi-Fi module restarts.
7. Within about 3 minutes, **Connected** turns on. The faucet reconnects by itself after every add-on restart, which takes about 3 minutes.

### DNS override
Make `touch2Ovoice-IoTHub.azure-devices.net` resolve to **Home Assistant's IP address as seen from the faucet**.

| DNS server | Where |
|---|---|
| UniFi Network | Settings → (Routing / Policy Table) → DNS records: Host (A) record |
| Pi-hole | Local DNS → DNS Records |
| AdGuard Home | Filters → DNS rewrites |
| OpenWrt / dnsmasq | `address=/touch2Ovoice-IoTHub.azure-devices.net/192.168.1.10` |
| pfSense / OPNsense | Services → Unbound DNS → Host Overrides |

- The hostname is built into the faucet's firmware, so a DNS override is the only way to redirect it.
- Some gateways (for example UniFi with ad blocking or content filtering) **answer DNS for every client themselves**. Then an override on a separate DNS server such as Pi-hole or AdGuard Home has no effect. Put the record on the gateway.
- The add-on looks up Delta's real hub through public DNS (1.1.1.1 and 8.8.8.8), so the override doesn't affect it.
- **Check:** "Setup status" shows `hub_resolves_to`, which is the address the faucet itself gets.

### Security: please read
- **Put the faucet on an isolated IoT VLAN or guest network.**
  - The faucet's Wi-Fi module has an **HTTP command API with no authentication**. Anyone on the same network can read and delete its files, change settings, flash firmware or factory-reset it.
  - Allow only: Home Assistant → faucet port 80, faucet → Home Assistant port 8883, and the faucet → DNS and internet (for hybrid mode).
- **About the faucet's certificate:**
  - The faucet's identity is an X.509 certificate and private key stored on the module. Anyone on its network can download them with the same unauthenticated API; that's how this add-on gets them. Whoever has them can connect to Delta's cloud as your faucet.
  - The add-on keeps that key, and the private key of its own CA, in its private storage (`/data`), not in `/share`.
  - The CA is installed on your faucet, so its key lets someone impersonate Delta's hub *to your faucet*. Treat Home Assistant backups as sensitive, because they include add-on data. Never post these files.
- **Only your faucet may use the relay.**
  - Connections are accepted only from `faucet_ip`.
  - The first MQTT packet must carry the faucet's device ID before anything is sent to Delta.
- **Firmware updates:**
  - With **Block unknown messages from Delta's cloud** on (the default), only the three known commands reach the faucet: water on/off, dispense and warm up.
  - Anything else is blocked, logged and shown in the "Blocked cloud message" sensor. That includes Azure direct methods and any new command, such as an update trigger that could break local control.
  - Turn it off only if you want Delta to be able to send the faucet anything.

### Uninstall or roll back
1. Remove the DNS override. Because `bc2025.crt` also contains DigiCert G2, the faucet reconnects straight to Delta within a few minutes.
2. Uninstall the add-on. Optionally, put plain DigiCert G2 back on the faucet: `python3 tools/fix_certificate.py <ip> --force`.
3. The original `bc2025.crt` is backed up as `bc2025-original.crt` in the add-on's private storage. It contains the expired Baltimore root, so restoring it isn't useful.

### Troubleshooting
- **Setup status `error`, "faucet not reachable"**:
  - Home Assistant can't reach the faucet on port 80. Check `faucet_ip` and your firewall rules between networks.
  - The add-on keeps retrying every 60 s until it has the faucet's certificate.
- **Setup status `waiting for DNS override`**: the faucet still resolves Delta's hub to a public address. Add the record, then press **Re-run setup**.
- **Connected stays off**:
  - The faucet only retries every few minutes. Press **Restart faucet Wi-Fi module**.
  - Check that the faucet can reach Home Assistant on port 8883.
- **Log shows `rejected connection from …`**: something other than `faucet_ip` tried to connect. If it's the faucet, its IP changed: reserve it in DHCP.
- **Last disconnect reason**:
  - `faucet closed the connection` or `faucet silent for 90s` point to the faucet's Wi-Fi.
  - `Delta cloud closed the connection` points to Delta.
  - Short drops of 2–3 minutes a few times a day are normal for this module.

### Faucet protocol notes
For anyone extending this.

- **Transport:** MQTT 3.1.1 over TLS 1.2. The faucet uses cipher `ECDHE-RSA-AES128-GCM-SHA256`. Keepalive is 55 s. Everything is QoS 0.
- **CONNECT:** client ID = device ID (the Wi-Fi MAC, no colons). Username `touch2Ovoice-IoTHub.azure-devices.net/<id>/api-version=2016-11-14`. Authentication is by X.509 client certificate.
- **The faucet subscribes to:** `devices/<id>/messages/devicebound/#` and `$iothub/methods/POST/#`.
- **Faucet → cloud,** on `devices/<id>/messages/events/`:
  - **Boot status message:** `{"status":"ok","mcuVer":{…},"Outage":{"Duration":…,"Reason":…},…}`.
  - **Hourly usage report:** `{"usage":"<mL>","valveOnTime":"<s>","totalOnCount":…,"voiceOnCount":…,"totalOffCount":…,"voiceOffCount":…,"voltageMeasuredMV":…,"RSSI":…}`. The counters reset after each report.
- **Cloud → faucet commands:**
  - `{ "state": "on" }` and `{ "state": "off" }`
  - `{ "dispense": "<mL>" }`
  - `{ "preheat": "<°F>" }`
  - Hand wash = on, then off.
- ⚠️ **Commands need Azure's property bag on the topic:**
  `devices/<id>/messages/devicebound/%24.to=%2Fdevices%2F<id>%2Fmessages%2FdeviceBound&%24.exp=<UTC now+10s, URL-encoded, e.g. 2026-01-01T12%3A00%3A10.1230000Z>`.
  The faucet accepts a command on the bare topic at the MQTT level but **does nothing**.
- **Module API:** `POST http://<faucet>/command` with `{"flags":0,"command":"<ZentriOS command>"}`. Files can be read with `GET http://<faucet>/<file>`. Useful commands:
  - `ver`, `ls`, `list` (open connections), `nlo <host>` (DNS lookup), `reboot`.
  - File upload: `fcr -o <name> <size>` returns a handle, then send `write <handle> <n>` with a `"data"` field, in chunks of 512 bytes or less.
  - The module allows only about 2 network connections at once.

### Development
```sh
python3 tests/test_setup.py    # setup + certificate fix, against a simulated faucet module
python3 tests/test_relay.py    # relay end to end: simulated faucet, Delta cloud, setup
```
The tests need Python 3.12 and the `openssl` command. `paho-mqtt` is optional for the tests.

### Credits
- Cloud-side Home Assistant integration for these faucets: [cdmicacc/delta-voiceiq-2.0-ha](https://github.com/cdmicacc/delta-voiceiq-2.0-ha).
- License: [MIT](LICENSE).
