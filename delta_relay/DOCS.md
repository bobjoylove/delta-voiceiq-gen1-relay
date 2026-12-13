# Delta Faucet Relay

Local control for **Delta VoiceIQ Gen 1** faucets (unofficial). Full guide, security notes and troubleshooting: <https://github.com/bobjoylove/delta-voiceiq-gen1-relay>.

## Before you start
- **Mosquitto broker:** install the add-on and set up the MQTT integration. Create a non-admin Home Assistant user for this add-on to log in to MQTT.
- **Fixed IP:** give the faucet a DHCP reservation on your router.
- **Port 8883** on Home Assistant must be free. Unmap Mosquitto's TLS port if it uses 8883.
- **Recommended: put the faucet on an isolated IoT network.** Its Wi-Fi module has an HTTP API with no password, and its certificate and key can be read by anyone on that network.

## Setup
1. Set `faucet_ip`, `mqtt_user` and `mqtt_pass`, then start the add-on. It sets up the faucet automatically; see the log.
2. On your router or DNS server, make **`touch2Ovoice-IoTHub.azure-devices.net`** resolve to Home Assistant's IP address.
3. Press **Re-run setup** on the Delta Faucet device. **Setup status** should show `ready`.
4. **Connected** turns on within about 3 minutes.

## Notes
- **Faucet IP:** connections from any other address are refused.
- **Modes:**
  - **hybrid** (default): the Delta app and Alexa keep working.
  - **local**: never contacts Delta, so the app and Alexa stop working.
- **Block unknown messages from Delta's cloud** (default on): only water on/off, dispense and warm up reach the faucet. Firmware-update triggers and anything else unexpected are blocked and shown in the "Blocked cloud message" sensor.
- **Reconnecting:** after each add-on restart, the faucet takes about 3 minutes to reconnect.
- **Updating the add-on:** check afterwards that `mqtt_pass` is still set.
- **Rolling back:** remove the DNS record. The faucet then reconnects directly to Delta, because DigiCert G2 is also installed.
