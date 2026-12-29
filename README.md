# osb-bridge

**osb-bridge** is a small companion app that connects simulated **ESP32** and **Raspberry Pi Pico W** circuits running in [Open Source Box](https://opensourcebox.com) to your computer's real local network.

Normally a browser circuit simulator keeps the virtual board inside the browser. With osb-bridge, a simulated board can join your LAN, so you can open its web server from your own browser, point `curl`, MQTT clients, Node-RED or Home Assistant at it, or let the sketch reach devices on your network, before you buy or flash real hardware.

- Website and downloads: <https://opensourcebox.com>
- Source: <https://github.com/osblab/osb-bridge>
- License: [MIT](LICENSE)
- [Code signing policy](#code-signing-policy)

## How it works

The Open Source Box page sends the virtual board's Ethernet frames to osb-bridge over a WebSocket relay, and osb-bridge puts them on your network in one of two modes:

| Mode | What happens | Requirements |
| --- | --- | --- |
| **Ethernet (Layer 2)** | Frames go straight onto your wired network adapter, so the simulated board gets an IP address from your real router by DHCP and behaves like a device plugged into your LAN. | Windows: [Npcap](https://npcap.com/) installed. Linux: permission to open `AF_PACKET` sockets. |
| **Wi-Fi / NAT fallback** | Used on Wi-Fi (or when Layer 2 is unavailable). osb-bridge acts as a small user-space gateway: the board gets `10.77.0.2`, outbound TCP/UDP/DNS go out through your computer, and inbound TCP ports of the board are forwarded to `127.0.0.1` on your computer (for example board port `80` at <http://127.0.0.1:8080>). You can choose the host port for each forwarded board port. | No driver and no administrator rights. |

No virtual network adapter or kernel driver is installed by osb-bridge itself.

## Using it

1. Download `osb-bridge.exe` (Windows) from [Open Source Box](https://opensourcebox.com) or from the [Releases](https://github.com/osblab/osb-bridge/releases) page, and start it. On Windows it runs in the system tray and shows a 6-digit pairing code.
2. In Open Source Box, open a circuit with an ESP32 or Raspberry Pi Pico W, open the **LAN Bridge** panel, and enter the pairing code.
3. Start the simulation. The panel shows the mode (Ethernet or NAT), the board's IP address, and any forwarded ports.

To stop using it, quit osb-bridge from the tray icon (or press Ctrl+C in console mode) and delete the downloaded file. osb-bridge does not install a service or start with Windows.

### Command-line options

```
osb-bridge [options]
  -listen string    local pairing address (loopback only) (default "127.0.0.1:47621")
  -adapter string   adapter name to use (default: auto)
  -nat              force the NAT fallback even on Ethernet
  -no-tray          console only (no Windows tray icon)
  -version          print version and exit
```

## Security model

- **Loopback only.** The local control API listens on `127.0.0.1:47621` only. If `-listen` is set to a non-loopback address, osb-bridge refuses to start.
- **Origin check.** Browser requests to the local API are accepted only from `https://opensourcebox.com` (or a local development page on `localhost` / `127.0.0.1`). Other websites cannot control it.
- **Pairing code.** A page must present the one-time 6-digit pairing code shown by osb-bridge before it can attach a simulated board. The code changes after each successful pairing and when you ask for a new one.
- **Per-run bridge token.** Each simulation run gets its own bridge session from Open Source Box; the page passes that run's token and WebSocket URL when it attaches, and osb-bridge only connects to Open Source Box bridge sockets (`wss://opensourcebox.com/.../ws/lan-bridge/...`) or a local development server, never to an arbitrary host.
- **No remote administration.** There is no remote control channel, no cloud account, and no listening port other than the loopback API and the `127.0.0.1` port forwards you (or the automatic port 80 forward) request.
- **Forwarded ports are local.** In NAT mode, forwarded board ports listen on `127.0.0.1` only, so other devices on your LAN cannot reach them.

Please report security issues as described in [SECURITY.md](SECURITY.md).

## Building from source

Requirements: [Go](https://go.dev/dl/) (the version in [`go.mod`](go.mod) or newer). osb-bridge uses only the Go standard library; there are no third-party Go dependencies and no CGO.

```sh
git clone https://github.com/osblab/osb-bridge.git
cd osb-bridge
go test ./...

# Windows (64-bit), tray app:
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false \
  -ldflags "-s -w -H windowsgui -buildid=" -o osb-bridge.exe .

# Windows console build (optional):
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false \
  -ldflags "-s -w -buildid=" -o osb-bridge-console.exe .

# Linux:
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -o osb-bridge-linux .
```

With the same Go version and these flags the build is reproducible: building the same commit twice produces byte-identical files.

### Windows icon and version metadata

The Windows executables embed the Open Source Box icon and version information (Product name `osb-bridge`, version equal to `const version` in `main.go`). These resources are committed as `rsrc_windows_amd64.syso` and `rsrc_windows_arm64.syso`, which the Go toolchain links automatically. To regenerate them after changing the icon or the version:

```sh
python3 tools/gen_resources.py          # uses the version from main.go
python3 tools/gen_resources.py --check  # verify the committed files are up to date
```

`assets/favicon.svg` is the source logo for `osb-bridge.ico`.

### Release builds

Tagged releases (`v*`) are built by GitHub Actions from this repository; see [`.github/workflows/release.yml`](.github/workflows/release.yml). Each release publishes the binaries and a `SHA256SUMS.txt` file.

## Code signing policy

See [SECURITY.md](SECURITY.md#code-signing-policy) for the full code signing policy, team roles, build provenance and privacy policy.

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

## Privacy

osb-bridge does not collect telemetry, analytics or personal data. It only exchanges network traffic between the simulated board and your network, and relay traffic with Open Source Box, when you connect it from the Open Source Box page. See the [privacy policy](SECURITY.md#privacy-policy).
