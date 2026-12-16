# Windows 365 / Azure Virtual Desktop Connectivity Diagnostics

A lightweight English-language diagnostic tool for IT professionals and support engineers that tests network connectivity for **Windows 365 Cloud PC** and **Azure Virtual Desktop (AVD)** environments from the client's perspective.

1. **Download & run** the scanner exe — no install, no admin rights
2. It performs ~23 network tests in ~30 seconds
3. Results **automatically open** in a web dashboard

```
┌──────────────────┐         ┌──────────────────────────────────┐
│  Local Scanner   │────────▶│  Web Dashboard (GitHub Pages)    │
│  W365Local       │  opens  │  paulcollinge.github.io/         │
│  Scanner.exe     │  browser│  W365ConnectivityTool            │
└──────────────────┘         └──────────────────────────────────┘
```

## Quick Start

### 1. Download the scanner

[**⬇ Download W365LocalScanner.exe**](https://github.com/PaulCollinge/W365ConnectivityTool/releases/latest/download/W365LocalScanner.exe)

Run it — results automatically open in your browser.

### 2. View the web dashboard

The dashboard is at [**paulcollinge.github.io/W365ConnectivityTool**](https://paulcollinge.github.io/W365ConnectivityTool/). The scanner opens this automatically, but you can also visit it directly to run browser-side tests.

## Command-line options

| Flag | Effect |
|------|--------|
| `<path>` | Write results to a custom JSON path (default `W365ScanResults.json`). Local paths only — no UNC or `..`. |
| `--no-browser` (`--headless`) | Run all tests and write the JSON, but do **not** open the browser. For unattended / agent (RDAgent) use on Cloud PC / Session Host. |
| `--cloudpc` / `--avd` | Force host mode when Azure IMDS auto-detection is blocked. |
| `--watch [5m\|300s\|until-stopped]` | Continuous Session Watch monitoring after the one-shot snapshot (opt-in). |
| `--watch-only [5m\|300s\|until-stopped]` | Start Session Watch without a full scan. No snapshot or configured proxy comparison is available. |
| `--interval [Ns]` | Wait between samples for either Watch mode (default 3s, clamped 2–60s). Probe time adds to this delay. |

### Capturing sign-in or a reconnect

Run `W365LocalScanner.exe --watch-only 5m` before connecting. For a host, start `W365LocalScanner.exe --avd --watch-only 5m --no-browser` (or use `--cloudpc`) before sign-in, for example via a scheduled task. Wait for sampling to start. Open each `W365WatchTimeline.json` separately. The device and host can use different routes.

Watch compares Windows events with the nearest observed route, VPN adapter or network software change within 15 seconds. Timing does not prove cause. The scanner probe verdict is separate. The one-shot host scan and client Live Connection Diagnostics show up to 15 recent events from the last 24 hours. Check Windows App for the active transport.

Gateway sockets are established IPv4 TCP connections from recognised client processes or the process hosting Remote Desktop Services. They can belong to other sessions. A connection may disappear after setup. UDP bindings have **no remote peer**. Neither a request to a TURN address nor a successful UDP event proves a relay was selected. Missing logs, short-lived connections and transparent forwarding can leave the result unknown.

### Optional vendor comparison

In Session Watch, choose **Compare vendor flow records**. Use a JSON file in this format, not a raw vendor export. Only include actions explicitly reported by the product. Example with fictional data:

```json
{"machineName":"CLIENT01","flows":[{"timestamp":"2026-01-01T12:00:00Z","product":"GlobalProtect","action":"Tunnel","protocol":"TCP","pid":1234,"local":"10.0.0.2:50000","remote":"40.64.144.1:443"}]}
```

Use `GSA`, `Zscaler` or `GlobalProtect`, and `Tunnel`, `Bypass` or `Block`. The comparison requires the same machine name, a timestamp with time zone during capture and within three seconds of a sample, PID and local IPv4 address and port. TCP also requires the same Gateway peer. For UDP the vendor must report a destination in `51.5.0.0/16` on port 3478; wildcard bindings are excluded. These are possible matches, not proof of the session's route. No match is inconclusive. The dashboard reads up to 5,000 records (2 MB) locally and does not save them in the timeline.

Review timelines before sharing. They include IP addresses, ports, process IDs, network software, adapter names and event times. Session event summaries omit user names and raw event descriptions.

Session Watch treats outbound SNAT addresses on Cloud PCs and AVD session hosts
as a learned pool: normal rotation within that pool is informational, while an
egress change accompanied by a W365 route or local network environment change
remains a warning. Client mode continues to warn on every egress-IP change.

## Direct Stream routing evidence

The scanner reports the **Gateway connection** (TCP 443) and **TURN connection** (UDP 3478) separately for the user's device and the remote host. Expand **Technical details** to see the tested address, response time, Windows routes, selected adapters and running software. Session Watch records endpoint routes and, on clients, established IPv4 gateway sockets and connections to recognised local agents. A client connection to a proxy is not proof of what that proxy forwarded.

- **VPN adapter match** means a live socket's local address matched an adapter identified by name, description or PPP type. It does not prove where that adapter sends traffic.
- **Confirmed proxy** means the proxy accepted the scanner's unauthenticated HTTP CONNECT request. HTTP 407 (authentication required), 403 (forbidden), refusal and timeout are separate outcomes, not proof of forwarding. The scanner compares its own decision with the user proxy, static WinHTTP settings and native WinHTTP automatic resolution (configured PAC script or WPAD). Windows App can use different settings.
- **Appears direct** requires a successful test and consistent routes over Ethernet, Wi-Fi, cellular or a recognised Hyper-V/VMware guest device. A virtual adapter name alone is insufficient. Gateway TCP also requires direct proxy decisions and matching Gateway DNS and certificate checks without steering or inspection warnings. TURN UDP needs a known direct exit or a recognised ISP with corroborating HTTPS evidence (same ISP address or a different VPN/SWG address). Running software alone does not prevent this assessment.
- **Likely tunnelled** and **Mixed routes** describe scanner evidence, not a verified session path. **VPN route selected** reports the Windows route when the endpoint did not respond. **Conflicting evidence** flags disagreement or invalid egress settings. **Inconclusive** or **Not tested** means there isn't enough evidence to decide.

Optionally set `W365_DIRECT_CIDRS` and `W365_TUNNEL_CIDRS` in the scanner's environment to known public egress prefixes (comma or semicolon separated, e.g. `203.0.113.0/25;203.0.113.128/25`, using your own addresses). Do not classify shared NAT addresses as direct. Invalid or conflicting ranges cannot establish UDP bypass.

The scanner checks IPv4 routes. IPv6-only and dual-stack service answers are labelled as incomplete rather than assuming IPv4 results cover IPv6. Microsoft and cloud-provider ownership can be expected on a Cloud PC but cannot establish bypass. Unknown owners stay inconclusive without independent evidence. The separate relay hostname certificate test uses TCP 443, not UDP 3478. Neither an unfamiliar certificate nor a DNS alias identifies a tunnel by itself.

To compare scans, save a full JSON export, run another scan on the same machine, then select **Compare** and open the earlier export. Routing differences appear even when both tests passed. Browser STUN uses a different service and is shown only as context. A change in response time alone does not establish a change in routing.

Zscaler and GlobalProtect can forward traffic using application rules or packet filters without changing the Windows route. To verify a session, compare its time, process and destination with the vendor's forwarding logs. Matching or different HTTPS and TURN addresses alone cannot confirm bypass.

## DNS diagnostics

The map shows **Client DNS** and **Cloud PC DNS** (or **Session Host DNS**)
separately when both sides' results are imported. Each card shows its own
DNS timing, CNAME-chain validation, and DNS-integrity checks.

Pure Cloud PC DNS timing requires a current scanner build containing
`C-TCP-03`; older scans still show their available checks without borrowing
client timings. Browser-only timing is labelled **DNS+TCP+TLS**, not pure
DNS latency.

## Verify the download

Every release includes a **SHA256 checksum** in the [release notes](https://github.com/PaulCollinge/W365ConnectivityTool/releases/latest) and is built with [GitHub artifact attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds) (SLSA provenance).

```powershell
# Verify checksum (compare with value in release notes)
(Get-FileHash W365LocalScanner.exe -Algorithm SHA256).Hash
```

```bash
# Verify build provenance (requires GitHub CLI)
gh attestation verify W365LocalScanner.exe --repo PaulCollinge/W365ConnectivityTool
```

## Privacy

- The scanner uses the GeoIP providers below to look up the network owner of the public address reported by the TURN probe. Review diagnostics before sharing: they can include IP addresses, proxy hosts, adapter names, process names and PIDs.

- The project operates no backend and collects no first-party telemetry or tracking
- Scanner and Session Watch results are processed locally and normally passed to the dashboard in URL fragments, which are not sent to GitHub Pages
- The dashboard runs client-side, but deliberate connectivity tests and UI assets send standard request metadata to Microsoft, GitHub, and the third-party services listed below
- Dashboard history keeps at most 10 diagnostic metric summaries in local storage with no time-based expiry; users can clear it
- Exports, sharing, email drafts, and Copilot analysis are user-initiated. A copied share link embeds compact diagnostics in a `#zresults=` fragment; anyone with the link can read them, but browsers do not send the fragment to the host/CDN/proxy
- Full source code is in this repo
- Public IP lookups use third-party GeoIP providers. With browser location permission, the main dashboard sends device coordinates rounded to two decimal places to OpenStreetMap Nominatim for a town or city lookup. This reduces precision but does not anonymise location. Decline permission to use IP-based estimates instead. See [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES).

### Reading and comparing reports

Import client and host results in either order. A new scanner snapshot replaces previous scanner measurements for that side. Combined JSON and share links preserve separate scan origins where known. Older combined reports may not identify both machines. Text export uses the recorded location, not the location of the person reviewing the report.

Only measured Passed, Warning and Failed results count towards before/after improvements or regressions. Missing or informational results are not comparable. Probe geography is informational: HTTPS egress, discovered Gateway and DNS-resolved TURN locations do not establish the active session path. DNS timing averages only successful lookups; a partial failure is at least a warning. A browser speed test with no usable Cloudflare response reports unavailable bandwidth, not a slow connection.
- Microsoft [Privacy Statement](https://privacy.microsoft.com/privacystatement)

## Project Structure

```
W365ConnectivityTool/
├── docs/                          # Web dashboard (GitHub Pages)
│   ├── index.html
│   ├── css/styles.css
│   └── js/
│       ├── config.js              # Endpoint configuration
│       ├── browser-tests.js       # Browser test implementations
│       ├── ui.js                  # UI rendering
│       └── app.js                 # Main application logic
├── src/
│   └── W365LocalScanner/          # Console scanner (produces W365ScanResults.json)
├── .github/workflows/
│   ├── deploy-pages.yml           # Deploy website to GitHub Pages
│   └── build-scanner.yml          # Build & release scanner exe
└── README.md
```

## Test Matrix

| Test | Browser | Local Scanner | Notes |
|------|---------|---------------|-------|
| Endpoint HTTPS Reachability | ✅ | — | Uses `fetch()` with `no-cors` |
| User Location | ✅ | — | ipinfo.io GeoIP (HTTPS) |
| ISP Detection | ✅ | — | ipinfo.io (HTTPS) |
| Connection Type | ✅ | — | Network Information API |
| Gateway HTTPS Reachability | ✅ | — | Fetch timing |
| Gateway Latency | ✅ | — | 5-sample fetch timing |
| DNS Resolution Performance | ✅ | — | Fetch timing proxy |
| WebRTC / STUN | ✅ | — | RTCPeerConnection ICE |
| NAT Type (WebRTC) | ✅ | — | ICE candidate analysis |
| WiFi Signal Strength | — | ✅ | `netsh wlan` |
| Router/Gateway Latency | — | ✅ | ICMP ping |
| Network Adapters | — | ✅ | .NET NetworkInterface |
| Bandwidth Estimation | — | ✅ | HTTP download test |
| Machine Performance | — | ✅ | CPU/RAM/OS info |
| Teams Optimization | — | ✅ | Registry + process check |
| Raw TCP Port Connectivity | — | ✅ | TcpClient socket |
| DNS CNAME Chain | — | ✅ | nslookup + DNS.Resolve |
| DNS Hijacking Check | — | ✅ | Verifies DNS responses resolve to Azure IPs |
| TLS Inspection | — | ✅ | SslStream cert validation |
| Proxy/VPN/SWG Detection | — | ✅ | Gateway routes, proxy decisions, CONNECT and live TCP sockets |
| Gateway Used & Proximity | — | ✅ | GeoIP on gateway IP, distance calc |
| TURN Relay (UDP 3478) | — | ✅ | UdpClient STUN request |
| TURN Relay Location | — | ✅ | GeoIP on relay IP |
| NAT Type (Socket STUN) | — | ✅ | Raw STUN binding |
| TURN TLS Inspection | — | ✅ | SslStream to relay:443 |
| TURN Proxy/VPN | — | ✅ | Relay routes, mapped UDP address, egress ownership and firewall checks |

## Building

### Local Scanner
```powershell
# Build
dotnet build src/W365LocalScanner/W365LocalScanner.csproj

# Publish self-contained exe
dotnet publish src/W365LocalScanner/W365LocalScanner.csproj -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:PublishTrimmed=true -o publish
```

## Deployment

1. **Push to GitHub** — the `deploy-pages.yml` workflow automatically deploys the web dashboard to GitHub Pages
2. **Create a tag** (e.g. `git tag v1.0.0 && git push --tags`) — the `build-scanner.yml` workflow builds and publishes the scanner exe as a GitHub Release
3. Update the download link in `docs/index.html` to point to your GitHub Releases URL

## Requirements

- **Web Dashboard**: Any modern browser (Chrome, Edge, Firefox, Safari)
- **Local Scanner**: Windows 10/11 (x64), no dependencies (self-contained .NET 8)

## Language and regional formats

- The preview UI and documentation are currently available in **English**; the product does not expose a language selector or fallback chain.
- The web dashboard derives locale metadata and human-readable dates/times from the browser or operating-system regional settings.
- ISO dates used in filenames, diagnostic output, and machine-readable data remain culture-invariant for interoperability.
- Scanner JSON, dashboard imports and exports, email attachments, CSV output, and share links preserve Unicode text as UTF-8, including complex scripts, supplementary characters, emoji, and combining sequences.
- Imported diagnostic values use automatic bidirectional paragraph flow while the English navigation and layout remain left-to-right.
- The dashboard has no editable free-text field, linguistic search, or user-visible alphabetic sort. Its controls use file selection, fixed status filters, and numeric, chronological, severity, or deterministic technical ordering, so IME editing and locale-aware collation checks are not applicable.

## References

- [Windows 365 Network Requirements](https://learn.microsoft.com/windows-365/enterprise/requirements-network)
- [AVD Required URLs](https://learn.microsoft.com/azure/virtual-desktop/required-fqdn-endpoint)
- [Direct Stream Shortpath](https://learn.microsoft.com/azure/virtual-desktop/rdp-shortpath)
- [Teams on AVD](https://learn.microsoft.com/azure/virtual-desktop/teams-on-avd)
