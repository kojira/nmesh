# nmesh

English | [日本語](README.ja.md)

A mesh VPN whose devices find each other over Nostr and connect directly with WireGuard (prototype).

- No central server. The member list (signed by the admin) and connection info are exchanged as ephemeral Nostr events, encrypted twice.
  - The outer key moves forward one way every minute, and the inner layer is encrypted between one-time keys. Even if a key leaks, past exchanges can't be read.
  - Normally it only subscribes and sends nothing. It queries only when it starts, when the network changes, and when a connection is lost.
- Data goes directly between devices over WireGuard (wireguard-go). STUN and hole punching get through NAT. There are no relay servers; optionally, the admin can let chosen member devices relay (§23).
- `nmesh up` defaults to a userspace mode that needs no root (SOCKS5, exposing ports, forwarding from local ports). `--mode tun` creates an OS interface (root required).
- On a Mac it can run as a root service (LaunchDaemon, tun mode, DNS registered with the OS), and serve HTTPS with the mesh's certificate authority and `nmesh serve`. The service is updated without sudo (DESIGN §18).
- Per-device reach (whom each device can reach, §20), several networks on one device (§21), and reaching a tailnet or LAN through a member (routes, §22).
- An iOS app (NetworkExtension): the mesh VPN, and a NIP-46 signer for apps and browsers on the same iPhone (§19).
- An Android app (VpnService): join with an invite, turn the VPN on and off, see the devices, mesh names, and routes; use an exit node; admin screens when this device is an admin (add and remove devices, reach, relay, exit, admins, routes); Nostr keys (import only, kept in the Android Keystore) and a NIP-46 signer for other apps on the device; a step to trust the network certificate in the browser (§27).

The CLI and logs are in English, or in Japanese when `NMESH_LANG`, `LC_ALL`, `LC_MESSAGES`, or `LANG` starts with `ja` (for the service, which has no `LANG`, set `"lang": "ja"` in its `config.json`).

## Install

Download the archive for your OS from the [latest release](https://github.com/kojira/nmesh/releases/latest) and check it against `SHA256SUMS`:

| OS | Archive |
|---|---|
| macOS (Apple silicon) | nmesh_&lt;version&gt;_darwin_arm64.tar.gz |
| macOS (Intel) | nmesh_&lt;version&gt;_darwin_amd64.tar.gz |
| Linux (x86-64 / arm64) | nmesh_&lt;version&gt;_linux_amd64.tar.gz / nmesh_&lt;version&gt;_linux_arm64.tar.gz |
| Windows (x86-64, **experimental**) | nmesh_&lt;version&gt;_windows_amd64.zip |

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing
tar xzf nmesh_<version>_<os>_<arch>.tar.gz
./nmesh version
sudo install -m 755 nmesh /usr/local/bin/nmesh   # optional
```

- macOS: while the release binaries are unsigned (the release notes say so), remove the quarantine flag after extracting: `xattr -d com.apple.quarantine nmesh`.
- Linux: `nmesh up` (userspace) needs no root; `--mode tun` needs root. `nmesh service` is macOS only, so write a systemd unit yourself to run it as a service.
- Windows: experimental. Userspace/SOCKS mode only; tun is untested on Windows.
- From source: `go build -ldflags "-X main.version=$(git describe --tags --always --dirty)" -o nmesh .` (Go version from `go.mod`).

## Usage

```sh
# On the admin device
nmesh init
nmesh admin create mymac
# On the joining device
nmesh init
nmesh id                      # send the printed npub to the admin
# When the admin adds it, an invite is printed (hand it over securely, not through Nostr)
nmesh admin add <npub> linux1
# Someone else's device, only to chosen devices (DESIGN §20). Change it later: nmesh admin reach friend all
nmesh admin add <npub> friend --reach mymac
# On the joining device
nmesh join nmesh-invite:...
# On both
nmesh up
nmesh status
nmesh ping linux1
curl --socks5-hostname 127.0.0.1:1080 http://linux1.mesh/
# Without SOCKS (userspace): forward a local port into the mesh (forward in config.json; applied on restart)
nmesh forward add 127.0.0.1:18001 linux1:80
curl http://127.0.0.1:18001/
```

### Run as a service on a Mac and serve HTTPS inside the mesh (DESIGN §18)

```sh
# Service (root LaunchDaemon, tun mode, DNS registered in /etc/resolver). To import the current state directory:
sudo nmesh service install --import ~/.nmesh      # stop the nmesh being imported first
nmesh status                                      # users in the admin group can see it without sudo
# On the admin device, create the mesh's certificate authority (the CA certificate goes on the member list; this device's server certificate is issued automatically)
sudo nmesh ca init
# Accept HTTPS on the mesh IP's :443 and forward it to a local app (the sender is passed in Nmesh-* headers)
# If the service is running, admin users can do this without sudo, and it applies at once without a restart
nmesh serve add :443 http://127.0.0.1:8780
# The CA's name and fingerprint (compare with the fingerprint on the iPhone's guide screen)
nmesh ca show
# On an iPhone, install the CA from "Open devices in a browser" on the app's Devices screen.
# Without the app, export a configuration profile and hand it over (after installing it, turn it on in Certificate Trust Settings)
sudo nmesh ca export --format mobileconfig --out nmesh-ca.mobileconfig
# Other members' server certificates renew automatically (members with serve ask the admin device over the mesh). For manual use:
sudo nmesh admin cert linux1
# Stop (the state is kept; --purge also deletes the keys)
sudo nmesh service uninstall
```

The headers passed to the app behind it (such as `Nmesh-Peer-Pubkey`) are specified in DESIGN.md §18.3.

### Join several networks at once (work and private, for example; DESIGN §21)

One device can be in separate networks at the same time (each with its own admin, member list, keys, CA, range, and domain). There is no switching: the name (`*.home`, `*.work`) and the range decide where traffic goes. Networks are not connected to each other (a device in both does not relay). This device's key is different in each network, so the admin of one network can't learn its ID in the other.

```sh
nmesh networks                         # list (name, domain, range, on/off, connected count)
# Join a second one: create a new key for that join, and send the npub to that network's admin
nmesh id --new
nmesh join nmesh-invite:...            # invites whose range or domain clashes are refused
# Create a second one yourself (without a range, a random /16 that clashes with nothing is picked)
nmesh admin create mymac --name work --domain work
# With two or more networks, commands that pick a network take --net (name, domain, or ID prefix) or NMESH_NET
nmesh --net work admin add <npub> server1
nmesh --net home serve add :443 http://127.0.0.1:8780
nmesh networks off work                # turn off without stopping (the other networks keep running)
nmesh --net work leave                 # leave (also deletes this device's key for that network)
```

On a device in both networks, a service listening on all addresses (ssh, for example) is reachable from members of both. To offer something to only one, use `serve` (it listens on that network's mesh IP). On iOS, with two or more networks the home screen becomes a list of networks, each of which can be turned on and off (all of them run inside one VPN).

### Reach a tailnet or home LAN through a member (DESIGN §22)

One member (for example, a Mac that also runs Tailscale) becomes the gateway, and other members reach outside ranges with nmesh alone. The gateway receives the traffic inside itself (in userspace) and reconnects through the OS (no kernel forwarding, NAT, or sudo). To outside machines, the traffic appears to come from the gateway.

```sh
# The whole tailnet and MagicDNS names, through mac (the iPhone reaches *.ts.net with Tailscale off)
nmesh admin route add mac 100.64.0.0/10 --dns ts.net
# The home LAN
nmesh admin route add mac 192.168.1.0/24
# Choose who can use it (omit for only the devices that can reach everyone; devices with a narrowed reach can use it only when listed)
nmesh admin route add mac 192.168.1.0/24 --users phone,tablet
nmesh admin route rm mac
nmesh admin show                       # routes and the devices that can use them
# Don't use routes on this device only (a Mac that also runs Tailscale, for example; ranges that have a more specific OS route are skipped automatically)
nmesh networks routes off home
```

Routes are per network. The gateway drops packets from devices that may not use the route, and doesn't answer their name lookups.

### Relay (optional, DESIGN §23)

When two members can't connect directly (two iPhones on hotel Wi-Fi that isolates clients, for example), a member the admin chose (Mac or Linux) can relay between them. It is off by default; there are no outside relay servers. Direct paths are still tried and used as soon as they come up.

```sh
nmesh admin relay mac on     # off to stop. nmesh status shows "Relayed (mac)" for relayed peers
```

### Exit node (optional, DESIGN §25)

An admin can make a member (Mac or Linux) an exit node. Members that can reach it (reach, §20) can then send their internet traffic (IPv4) out through it, for example from an iPhone on public Wi-Fi through your home connection. Each device chooses for itself; the default is not to use one.

```sh
nmesh admin exit server on      # off to stop. Shown in admin show and nmesh status
nmesh exit use server           # on a userspace device: SOCKS and DNS go out through server. nmesh exit off to stop
```

On the iPhone, choose it under "Exit node" on the network screen. Only IPv4 goes through the exit; IPv6 is blocked and AAAA answers are dropped while it's on, and DNS for non-mesh names goes to a public resolver (1.1.1.1) through the exit. Mesh names and route DNS suffixes resolve as before. If the exit isn't connected directly (relayed, §23, isn't used for it), internet traffic is blocked rather than leaked. Devices running in tun mode (the Mac/Linux service) can't use an exit yet.

The exit also lets users reach its own LAN, like Tailscale's exit nodes; it never connects to its loopback, link-local or mesh addresses. It forwards in userspace and doesn't change the exit's routing or firewall.

### Alerts when the VPN connection drops (DESIGN §26)

The Mac/Linux daemon (tun or userspace) can post to a webhook (Discord or Slack incoming webhook) when a connection drops. It alerts when a peer that was connected (direct or relayed) stays disconnected for 2 minutes, when that peer comes back (with how long it was down), and, once it is back online, when this device itself was offline for 2 minutes or more. Nothing is sent for peers never connected since start, during the first 2 minutes after start, or for peers removed from the member list; each state change alerts once.

```sh
nmesh alert set https://discord.com/api/webhooks/…   # no sudo (through ctl.sock). nmesh status shows "Alert: on (host)"
nmesh alert test                                    # send a test message now
nmesh alert off
```

The URL is a secret of this device: it never goes on the member list or on Nostr, and nmesh shows only its host. It is stored as `"alert_webhook"` in this device's top-level `config.json` (mode 0600), which you can also edit directly:

| Running as | File |
|---|---|
| Mac service | `/Library/Application Support/nmesh/config.json` (root; `sudo`) |
| Linux as root | `/var/lib/nmesh/config.json` |
| `nmesh up` as a user (userspace, or a systemd user unit) | `~/.nmesh/config.json` (or `--dir` / `NMESH_DIR`) |

```json
{ "mode": "tun", "alert_webhook": "https://hooks.slack.com/services/…" }
```

The daemon notices a change to the file within about 5 seconds; no restart is needed. Only `https://` URLs are accepted (plus `http://127.0.0.1` for testing). The body is `{"content": "...", "text": "..."}`, a short message in the daemon's language with the network and device names. Each post times out after 10 s and is retried up to 3 times; it never blocks the mesh. iPhones don't send alerts (watch them from a Mac or Linux device).

### More admins (DESIGN §24)

You can make another member device (an iPhone, for example) an admin with the same rights. From that device you can add and remove devices, change reach, routes and relay, and issue invites. Changes made by any admin reach the other admins.

```sh
nmesh admin promote iphone          # make it an admin (iOS: "Make admin" on the member screen)
nmesh admin add <npub> ipad --admin # invite as admin (iOS: "Invite as admin")
nmesh admin demote iphone           # back to a plain member (the last admin can't be demoted)
```

The mesh CA key stays on the device that created it; that device issues certificates.

The nmesh service can be swapped to a new version without sudo (DESIGN §18.5). First, as an admin user, run `nmesh service update-key init` to create the signing key (`~/.config/nmesh/update-key`), and have root trust the printed public key once (`sudo nmesh service trust-update-key <public key>`, or `sudo nmesh service install --update-key <public key>`). After that, `go build -ldflags "-X main.version=$(git describe --tags --always --dirty)" -o nmesh-new .` and then `nmesh service update ./nmesh-new`: the service copies the signed version, checks it, swaps it in, and restarts. If not all networks are running within 90 seconds, or the new version crashes while starting, it rolls back to the previous version (`/usr/local/bin/nmesh.prev`) automatically. The result is in `nmesh service update-status`.

The iOS app (runs the Go core inside a NetworkExtension) is in `ios/`: joining with an invite, creating a network, the device list and ping, management (adding devices, reach), the CA guide, notifications when a connection is lost, the list of several networks, and the Nostr signer. `ios/build-app.sh` builds it for the Simulator. Running it as a VPN requires the paid Apple Developer Program. Even without signing, `ios/sim-test.sh` runs the core inside the app in the Simulator and connects it to nmesh on the Mac for testing. See DESIGN.md §16, §19, §21.13. The app version is in `ios/Config.xcconfig` (`MARKETING_VERSION`, `CURRENT_PROJECT_VERSION`). Raise both with `ios/bump-version.sh` before distributing.

To build with your own IDs (including forks): `cp ios/Local.xcconfig.example ios/Local.xcconfig`, and set `NMESH_BUNDLE_ID` (the app's bundle ID; it also prefixes the other IDs) and `DEVELOPMENT_TEAM` (this file is not committed to git). In Apple Developer, register the App Group `group.<NMESH_BUNDLE_ID>` and attach it to both the app (`<id>`) and the extension (`<id>.tunnel`) IDs. Build signed with `ios/build-app.sh device-signed`.

The Android app is in `android/` (see DESIGN.md §27). It needs Go, gomobile (`go install golang.org/x/mobile/cmd/gomobile@latest && gomobile init`), the Android SDK and NDK, and JDK 17 (the one bundled with Android Studio works):

```sh
android/build-core.sh                 # Go core → android/app/libs/nmesh-core.aar
android/build-app.sh                  # → android/app/build/outputs/apk/debug/app-debug.apk
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

On a phone, turn on Developer options → USB debugging, connect it, and run the `adb install` line (or copy the APK to the phone and open it, allowing installs from that app). Then show the device's ID to an admin (`nmesh admin add <npub> <name>`), and paste the invite (or open the `nmesh://invite/…` link). Mesh names (`<device>.<domain>`) and route names resolve; other names go to the network's usual DNS. To open `https://<device>.<domain>` in the browser, use "Open devices in a browser": save the certificate, then install it in Settings → Security → More security settings → Install a certificate → CA certificate.

### NIP-46 signer on the iPhone (DESIGN §19)

The iOS version is also a NIP-46 signer. Import your Nostr key (`nsec` or `ncryptsec`) into nmesh (nmesh does not create or export keys), and apps and web apps in a browser on the same iPhone can ask it to sign just by pasting the bunker string on their login screen. Apps use `ws://127.0.0.1:4869` (no certificate needed).
Web apps in a browser (Safari, Chrome, etc.) use `wss://127.0.0.1:4870`, and first install, once, a certificate nmesh made on this iPhone (valid only for 127.0.0.1 and localhost; follow the guide on the Connections screen). The VPN extension keeps running in the background, so it answers without nmesh being in the foreground. For each app (each website by its Origin), you tap "Allow" once at first and choose "Sign automatically" or "Ask every time". Face ID is not used (protecting the device is the OS's job). No mesh membership is needed. The signer is on 127.0.0.1 only and can't be used from other devices in the mesh.
Large requests (such as a big follow list) work with clients that support the extended NIP-44 length prefix.
You can import several Nostr keys; each bunker string is for the key you choose on the Connections screen, and apps connected with it sign with that key.

For details, see [DESIGN.md](DESIGN.md) (in Japanese). Status: prototype (the CLI on Mac and Linux, the Mac service, and the iOS app are in real use; things may still change).

## Using relays politely

- The default relays (`wss://r.kojira.io`, `wss://x.kojira.io`, `wss://n.kojira.io`) are run by the author for nmesh and related apps: free, best-effort, no guarantee. For anything heavy or production, run your own relay and set it in `relays` in `config.json` (the iOS app only shows the relays, under Settings → Relays).
- Background: [a flood of ephemeral events on Nostr relays](https://gist.github.com/kojira/7580ca1d7b48979833a42eadf630e556) (Trystero clients announcing every few seconds to many relays). nmesh must never behave like that.
- What nmesh sends: only ephemeral kind 21777 events, encrypted (the relay can't read names, IPs or keys). It queries on start, on network change, when a peer is lost, on a poke and on key change, and answers other members' queries. Otherwise it only subscribes.
- It stops once peers are connected (checked every 5 s): with everyone connected it sends nothing, and pending retries are dropped.
- On start and after a network change, while a peer is still unreachable, it queries at 0 s, 5 s, 15 s, 30 s and 60 s after the trigger, then every 60 s until 10 minutes have passed: at most 14 queries in the first 10 minutes (at most 4 in any minute). This lets a second try get through a NAT that rewrites the source port (for example local port A seen from outside as port B) without minutes of waiting.
- After a poke, a key change or a roster change, it sends a query, then retries after 5 s, 15 s and 60 s (at most 4 queries in about 80 s).
- After that it sends one query every 5 minutes only while a peer stays offline (about 12 per hour). Each event goes once to each configured relay.
- Safety net: each network sends at most 30 events per minute (burst 30); above that it skips sending and logs once per minute. If a relay answers `OK false` with `rate-limited:` or `blocked:`, or doesn't answer in time, nmesh skips that relay for 5 minutes. Failing to connect at all (DNS or network not ready, e.g. right after boot) doesn't count.
- Reconnects back off from 1 s to 30 s with jitter. AUTH (NIP-42) uses a throwaway key, so relays don't learn the device's npub.
- The default relays are the author's own, used with consent. Don't add other people's relays to the defaults or to a fork without asking their operators. Remove dead relays from your config.
- Relay operators can cap the total volume of ephemeral events with [strfry-ratelimit](https://github.com/kojira/strfry-ratelimit).
- Please don't lower the backoff, restart in loops, add many relays you don't operate, or use public relays that don't want this traffic (check each relay's policy / NIP-11).
- Running a relay for nmesh: accept ephemeral kind 21777 and don't store it. AUTH is optional.
- Kind 24133 (NIP-46) only goes through the signer's local relay on 127.0.0.1, never public relays.

## License

MIT. See [LICENSE](LICENSE).
