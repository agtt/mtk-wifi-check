# How the flaws work

A summary of the [SAEnguine write-up](https://subjective.work/blog/saenguine/en.html) for readers who are not
Wi-Fi specialists. The write-up has the code references and the details; this page has the ideas.

All of it concerns `mt_wifi`, the closed-source driver MediaTek gives to router makers. Routers that run the open
source `mt76` driver (for example under OpenWrt) use different code and are not covered by these findings.

## Background: how a client normally joins

1. **Authentication and association.** The client says which security mode it wants. The router checks that the
   request matches what the network allows.
2. **Key agreement.** Both sides derive a master key (PMK) from the password. With WPA3 this step is called SAE.
3. **4-way handshake.** Both sides prove they hold the same master key and derive the session keys.

Someone without the password should fail at step 2 or 3.

## Joining without the password

Three weaknesses combine:

- **The security check can be skipped.** If the association request carries a WPS element, the driver does not
  validate the requested security mode at all.
- **The master key can be all zeros.** On that path the driver ends up with a master key of 32 zero bytes, a value
  anyone can use.
- **The router's random numbers are predictable.** The handshake depends on a random value from the router. The
  driver builds it from the router's uptime counter with no secret input, so it can be computed from outside.

Together these let a sender complete the handshake and exchange encrypted traffic with the router without knowing
the password. The author reports this over the air against a WPA3-only network.

## Reusing a client's earlier WPA3 login

After a WPA3 client disconnects, the driver keeps a record of its login. A sender that uses that client's MAC
address can complete a handshake against the stale record with a zero master key.

## Recovering a WPA3 master key from one capture

SAE relies on secret random values. The driver draws them from a 32-bit generator seeded from the uptime counter.
All 2^32 states can be searched in seconds, so one passively recorded WPA3 login is enough to derive that login's
master key.

## Removing clients and crashing the router

- A single forged authentication frame, or a forged four-address frame, makes the router drop a connected client.
- Two malformed frames (an OWE request without a key, and a handshake message sent in the wrong direction) cause a
  NULL pointer dereference in the kernel. The router reboots and is offline for about a minute.

## Other findings

Protected management frames can be bypassed by setting one bit in the frame category. On WPA2, unencrypted data
sent before the handshake is passed to the network stack. The write-up also lists memory-safety flaws, WPS PIN
derivation from the MAC address, and broadcast-isolation bypass.

## What was tested

The author tested on a GL.iNet Flint 2 (GL-MT6000), firmware 4.11.4, driver 7.6.7.1. Some items were confirmed over
the air, some only in emulation or by reading the code; the write-up marks which. Other vendors are named from
firmware analysis.
