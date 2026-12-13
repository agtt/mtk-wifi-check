# mtk-wifi-check

A passive check and a plain-language guide for the **SAEnguine** findings: authentication bypass and other flaws in
MediaTek's closed-source Wi-Fi driver (`mt_wifi`), which ships in the vendor firmware of some routers from GL.iNet,
ASUS, Xiaomi, TP-Link, Cudy and others.

This project is for people who own or run such a router and want to know two things: *am I likely affected*, and
*what can I do about it*. It contains no exploit code.

- Original research and proofs of concept: [subjective.work/blog/saenguine](https://subjective.work/blog/saenguine/en.html)
- [How the flaws work](docs/how-it-works.md)
- [What to do](docs/mitigation.md)
- [Device list](docs/devices.md)

## The check

`scan.py` reads Wi-Fi beacons and lists every network with the markers that matter here: whether the access point
advertises a MediaTek/Ralink vendor element, whether it advertises WPS, and which security modes it offers.

It only listens. It never sends a frame, so it cannot disturb a network.

```
SSID      BSSID              CH  SECURITY  PMF       WPS  DRIVER MARK  RESULT
HomeWifi  94:83:c4:00:00:01  6   SAE       required  yes  MediaTek     candidate
Cafe      ac:84:c6:00:00:02  11  PSK       off       -    -            no mark
```

### What the result means

| Result | Meaning |
|---|---|
| `candidate` | The access point advertises the MediaTek/Ralink driver family. It may be affected. Check the model against the [device list](docs/devices.md). |
| `no mark` | No vendor element was seen. This does not prove the access point is safe: the element can be absent. |

The check cannot prove a router is vulnerable. Only an active test against your own router can, and that needs the
original proofs of concept, Linux and an adapter that can inject frames.

### Requirements

Python 3.8 or newer and `tcpdump`. No packages to install.

### Use

From a capture file (any platform):

```bash
python3 scan.py --pcap capture.pcap
```

Record and check in one step (needs root):

```bash
# macOS: records on the current channel; Wi-Fi is offline while it runs
sudo python3 scan.py --iface en0 --seconds 20

# Linux: interface already in monitor mode; --hop steps through all channels
sudo python3 scan.py --iface wlan0 --seconds 60 --hop
```

On macOS you can also record with **Wireless Diagnostics → Window → Sniffer**, pick a channel, and pass the file it
saves in `/var/tmp` to `--pcap`. A `pcapng` file must be converted first: `tcpdump -r in.pcapng -w out.pcap`.

`--json` prints the result as JSON.

## Scope and law

Listening to beacons is passive. Testing whether a flaw works is not: do that only against equipment you own or are
authorised to test. Connecting to someone else's network without permission is a crime in most countries.

## Credits

The flaws were found and published by the author of [subjective.work](https://subjective.work/). This project
explains and links to that work and does not copy its code.

## License

MIT. See [LICENSE](LICENSE).
