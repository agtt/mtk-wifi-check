# Device list

Whether a router is affected depends on its chipset and firmware, not on its brand or country. It is affected when
it has MediaTek Wi-Fi and runs vendor firmware with the `mt_wifi` driver.

Status values:

- **confirmed**: tested over the air on real hardware.
- **named**: listed in the write-up from firmware analysis, not tested on hardware by its author.
- **not affected**: different chipset or driver.

| Vendor | Model | Firmware | Status | Source |
|---|---|---|---|---|
| GL.iNet | Flint 2 (GL-MT6000) | 4.11.4, driver 7.6.7.1 | confirmed | [write-up](https://subjective.work/blog/saenguine/en.html) |
| TP-Link | Archer AX80 | vendor | named | write-up |
| TP-Link | Archer AX55 Pro v2 | vendor | named | write-up |
| Xiaomi | BE5000 | vendor | named | write-up |
| ASUS | MediaTek-based models | vendor | named | write-up |
| Cudy | MediaTek-based models | vendor | named | write-up |
| TP-Link | TD-W9970 | vendor | not affected (Broadcom) | chipset |
| any | any router running OpenWrt (`mt76`) | OpenWrt | not affected | different driver |

The write-up notes that several Wi-Fi 7 firmware builds use `hostapd` and are not open to the most severe flaws.

## Adding a device

Open a pull request or an issue with:

- vendor, model and hardware revision
- firmware version
- how you know: over-the-air test on your own device, firmware analysis, or chipset only
- for a test: which proof of concept and what it printed
