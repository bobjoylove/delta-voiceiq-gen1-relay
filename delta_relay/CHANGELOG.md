# Changelog

## 0.5.0
- First public release.
- Automatic faucet setup: reads the device ID, copies the faucet's certificate, creates this install's CA and installs DigiCert G2 + that CA on the faucet (original backed up), checks the DNS override. New "Setup status" sensor and "Re-run setup" / "Restart faucet Wi-Fi module" buttons.
- Certificates and keys are kept in the add-on's private storage (`/data/certs`).
- Only the faucet may use the relay (`faucet_ip` allowlist + device ID check before contacting Delta).
- Unknown messages from Delta's cloud (e.g. firmware update triggers) are blocked by default.
- Water "off" (including the end of a hand wash) is retried while the faucet reconnects.
- Disconnect reasons, blocked-message sensor, input limits, capture rotation, add-on watchdog.
