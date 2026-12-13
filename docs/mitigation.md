# What to do

The findings were published without prior notice to vendors, so at publication there was no fix. This page lists
what is known to help, and separately what has not been verified.

## Known to help

1. **Run the open source driver.** The flaws are in the vendor driver `mt_wifi`. OpenWrt uses the open source
   `mt76` driver instead. If your router is [supported by OpenWrt](https://openwrt.org/toh/start), installing it
   removes the affected code. This is the author's own recommendation.
2. **Install vendor updates when they arrive.** Check the vendor's download page for your exact model and hardware
   revision. Do not wait for one before acting on the other points.
3. **Stop trusting the Wi-Fi password as a barrier.** Treat the wireless network as you would a public one:
   - Put a password on every service on the LAN: router admin page, NAS, cameras, printers.
   - Change the router's default admin password and turn off remote administration.
   - Use encrypted protocols (HTTPS, SSH, a VPN) for anything sensitive.
4. **Separate what matters.** Keep work machines or servers on a wired segment or a separate VLAN that wireless
   clients cannot reach.
5. **Replace the router** if it cannot run OpenWrt and the vendor has stopped updating it.

## Not verified: do not rely on these

- **Turning WPS off.** The bypass uses a WPS element in the client's request. Whether disabling WPS in the router
  settings closes that path has not been confirmed here. It is still good practice, but do not count on it.
- **Hiding the SSID or filtering MAC addresses.** Neither is a security control; MAC addresses are visible on the air.
- **WPA3-only mode.** The author reports the bypass against a WPA3-only network.

If you test one of these on an affected router you own, please open an issue with the model, firmware version and
result.

## How to tell if a fix arrived

A vendor changelog that mentions the Wi-Fi driver, SAE, or an advisory for these findings is the signal. The
passive check in this repository cannot tell a patched driver from an unpatched one.
