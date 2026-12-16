// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace W365LocalScanner;

internal record GatewayObservation(string Host, IPAddress Address, long RttMs);
internal record TurnObservation(IPAddress Relay, IPAddress? Source, long RttMs);
internal record GatewayDns(string Host, string? Indicator, string[] Addresses);
internal record GatewayTls(string Host, string? Address, string? Issuer, string Assessment);
internal record PathRoute(string Destination, string Kind, string Adapter, uint InterfaceIndex, string NextHop);
internal record LiveGateway(string Process, int Pid, string Local, string Remote, string Adapter, bool Vpn,
    string Kind = "Gateway", string? Listener = null);
internal record Egress(string Address, string? Organization, string Classification, string? Location = null);

internal sealed class PathEvidence
{
    public string Scope { get; set; } = "Scanner";
    public string Verdict { get; set; } = "Unknown";
    public string Route { get; set; } = "Unknown";
    public string? Host { get; set; }
    public string? Endpoint { get; set; }
    public long? RttMs { get; set; }
    public string? Proxy { get; set; }
    public string? WinHttp { get; set; }
    public string? SystemProxy { get; set; }
    public bool? ConnectAccepted { get; set; }
    public string? ConnectOutcome { get; set; }
    public string? AutoProxy { get; set; }
    public string? IpCoverage { get; set; }
    public GatewayDns? DnsCheck { get; set; }
    public GatewayTls? TlsCheck { get; set; }
    public string? EgressContext { get; set; }
    public bool Incomplete { get; set; }
    public Egress? Https { get; set; }
    public Egress? Turn { get; set; }
    public List<PathRoute> Routes { get; } = [];
    public List<LiveGateway> Live { get; set; } = [];
    public List<string> Components { get; } = [];
    public List<string> Notes { get; } = [];

    internal void AttachGatewayChecks(GatewayDns? dns, GatewayTls? tls)
    {
        if (Host == null) return;
        if (dns != null && Host.Equals(dns.Host, StringComparison.OrdinalIgnoreCase)) DnsCheck = dns;
        if (tls != null && Host.Equals(tls.Host, StringComparison.OrdinalIgnoreCase)) TlsCheck = tls;
        if (TlsCheck == null || DnsCheck == null)
        {
            Incomplete = true;
            Notes.Add("A matching Gateway DNS or certificate check was unavailable.");
        }
        if (DnsCheck?.Indicator != null)
            Notes.Add($"Gateway DNS suggests steering via {DnsCheck.Indicator}. This does not establish forwarding.");
        if (TlsCheck != null && TlsCheck.Assessment != "Expected chain")
            Notes.Add($"Gateway TLS: {TlsCheck.Assessment}. Check certificate and inspection policy.");
    }

    internal string Decide(bool udp, bool targetKnown)
    {
        var gateway = Live.Where(x => x.Kind == "Gateway").ToList();
        if (!udp && gateway.Any(x => x.Vpn))
            return gateway.Any(x => !x.Vpn) ? "Conflicting evidence" : "VPN adapter match";
        if (!udp && gateway.Count > 0 && (Route == "VPN" || ConnectAccepted == true || Proxy is not (null or "Direct" or "Unknown")))
            return "Conflicting evidence";
        if (!udp && ConnectAccepted == true) return "Confirmed proxy";
        if (Route == "Mixed") return "Mixed routes";
        if (!targetKnown) return Host == null ? "Not tested" : "Unknown";
        if (udp && (Turn?.Classification is "Conflicting" or "Invalid CIDR configuration" ||
            (Route == "VPN" && Turn?.Classification == "Direct"))) return "Conflicting evidence";
        if (Endpoint == null || RttMs == null) return Route == "VPN" ? "VPN route selected" : "Unknown";
        if (!udp && Route != "VPN" && (ConnectOutcome != null ||
            (Proxy is not (null or "Unknown" or "Direct") && (SystemProxy == "Direct" || WinHttp == "Direct" || AutoProxy == "Direct"))))
            return "Unknown";
        if (Route == "VPN" || (!udp && Proxy is not (null or "Direct" or "Unknown")))
            return "Likely tunnelled";
        if (udp && Turn?.Classification == "VPN/SWG") return "Likely tunnelled";
        if (Route is not ("Physical" or "Cellular" or "VM guest") || Incomplete) return "Unknown";
        if (udp)
        {
            if (Turn?.Classification == "Direct") return "Appears direct";
            if (Turn?.Classification == "ISP" && Https != null &&
                (Https.Classification == "VPN/SWG" && Https.Address != Turn.Address ||
                 Https.Classification == "ISP" && Https.Address == Turn.Address)) return "Appears direct";
            return "Unknown";
        }
        if (DnsCheck?.Indicator != null || TlsCheck is { Assessment: not "Expected chain" } ||
            Proxy != "Direct" || SystemProxy != "Direct" || WinHttp != "Direct" || AutoProxy is not (null or "Direct" or "No WPAD configuration found") ||
            Live.Any(x => x.Adapter == "Unknown" || x.Kind != "Gateway")) return "Unknown";
        return "Appears direct";
    }

    internal string Describe()
    {
        var lines = new List<string> { $"Target: {Host ?? "not discovered"}; local routes: {Route}" };
        if (Endpoint != null) lines.Add($"Tested endpoint: {Endpoint}; response: {RttMs} ms");
        if (IpCoverage != null) lines.Add(IpCoverage);
        if (DnsCheck != null) lines.Add($"Gateway DNS (Windows): {string.Join(", ", DnsCheck.Addresses)}");
        if (TlsCheck != null) lines.Add($"TLS: {TlsCheck.Host} ({TlsCheck.Address}), {TlsCheck.Assessment}, issuer: {TlsCheck.Issuer}");
        if (AutoProxy != null) lines.Add($"WinHTTP automatic proxy: {AutoProxy}");
        if (ConnectOutcome != null) lines.Add($"Proxy CONNECT: {ConnectOutcome}");
        if (EgressContext != null) lines.Add(EgressContext);
        if (Proxy != null)
            lines.Add($"Gateway proxy decisions - scanner: {Proxy}; user/PAC: {SystemProxy}; machine WinHTTP: {WinHttp}");
        lines.AddRange(Routes.Select(x => $"{x.Destination}: {x.Kind}, {x.Adapter} (interface {x.InterfaceIndex}, next hop {x.NextHop})"));
        lines.AddRange(Live.Select(x => $"Live {x.Kind}: {x.Process} PID {x.Pid}: {x.Local} -> {x.Remote} on {x.Adapter} {x.Listener}"));
        if (Components.Count > 0) lines.Add("Active components: " + string.Join(", ", Components));
        if (Https != null) lines.Add($"General HTTPS: {Https.Address} ({Https.Organization ?? "owner unavailable"}; {Https.Classification})");
        if (Turn != null) lines.Add($"UDP 3478 probe: {Turn.Address} ({Turn.Organization ?? "owner unavailable"}; {Turn.Classification})");
        lines.AddRange(Notes);
        lines.Add("Scanner probes are not Windows App sessions. Application rules, packet filters and upstream forwarding may change the path.");
        return string.Join(Environment.NewLine, lines);
    }
}

partial class Program
{
    static TestResult? _gatewayPath, _relayPath;
    static TurnObservation? _turnProbe;
    static GatewayObservation? _gatewayProbe;
    static GatewayDns? _gatewayDns;
    static GatewayTls? _gatewayTls;
    const string RelayName = "world.relay.avd.microsoft.com";

    static Task<TestResult> RunProxyVpnDetection() => AssessPath(false);
    static Task<TestResult> RunTurnProxyVpn() => AssessPath(true);
    static Task<TestResult> RunCloudTrafficRouting() => PathSummary("26", "cloud");
    static Task<TestResult> RunCpcRdpEgressInAzure() => PathSummary("C-NET-02", "cloudpc-tcp");

    static Task<TestResult> PathSummary(string id, string category)
    {
        var tests = new[] { _gatewayPath, _relayPath };
        return Task.FromResult(new TestResult
        {
            Id = id, Name = "Direct Stream path summary", Category = category,
            Status = tests.Any(t => t?.Status == "Warning") ? "Warning" :
                tests.All(t => t?.Status == "Passed") ? "Passed" : "Info",
            ResultValue = $"TCP: {_gatewayPath?.PathEvidence?.Verdict ?? "Not tested"}; UDP: {_relayPath?.PathEvidence?.Verdict ?? "Not tested"}",
            DetailedInfo = string.Join("\n", tests.Select(t => t?.ResultValue ?? "No observation")) +
                "\nSee the individual path tests. Local routes cannot establish whether traffic stays in Azure."
        });
    }

    static async Task<TestResult> AssessPath(bool udp)
    {
        var path = new PathEvidence();
        var result = new TestResult
        {
            Id = udp ? "L-UDP-07" : "L-TCP-07", Category = udp ? "udp" : "tcp",
            Name = udp ? "TURN UDP routing" : "Gateway TCP routing", PathEvidence = path
        };
        path.Host = udp ? RelayName : (await DiscoverRdpGatewayFromAfd()).host;
        var targets = new HashSet<IPAddress>();
        var tested = udp ? _turnProbe?.Relay : _gatewayProbe?.Host == path.Host ? _gatewayProbe?.Address : null;
        bool ipv6 = tested?.AddressFamily == AddressFamily.InterNetworkV6;
        if (tested != null)
        {
            if (!ipv6) targets.Add(tested);
            path.Endpoint = tested.ToString();
            path.RttMs = udp ? _turnProbe?.RttMs : _gatewayProbe?.RttMs;
        }
        if (path.Host != null)
        {
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                foreach (var ip in await Dns.GetHostAddressesAsync(path.Host, timeout.Token))
                {
                    if (ip.AddressFamily == AddressFamily.InterNetwork) targets.Add(ip);
                    else if (ip.AddressFamily == AddressFamily.InterNetworkV6) ipv6 = true;
                }
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException)
            {
                path.Incomplete = true;
                path.Notes.Add($"DNS lookup unavailable: {ex.Message}");
            }
        }
        SetIpCoverage(path, ipv6, targets.Count > 0);
        var targetKnown = tested?.AddressFamily != AddressFamily.InterNetworkV6 && targets.Count > 0 && targets.All(ip => InRange(ip, udp) ||
            (!udp && !InRange(ip, true) && LookupWvdRegionFromServiceTags(ip) != null));
        if (!targetKnown) path.Notes.Add("Missing or unexpected DNS answer. Check Private Link and service ranges before attributing DNS rewriting.");
        if (!udp && path.Host != null)
        {
            path.AttachGatewayChecks(_gatewayDns, _gatewayTls);
            await InspectProxy(path, new Uri($"https://{path.Host}"));
        }
        try
        {
            var adapters = ActiveInterfaces();
            var vpn = FindVpnAdapters().Select(n => n.Id).ToHashSet();
            foreach (var n in adapters.Values.Where(n => vpn.Contains(n.Id)))
                path.Components.Add($"Active adapter: {n.Name} ({n.Description})");
            var processes = RunningNetworkProcesses();
            foreach (var agent in _networkStackAgents.Where(a => processes.Values.Contains(a.proc, StringComparer.OrdinalIgnoreCase)))
                path.Components.Add($"Running: {agent.label} ({agent.proc})");
            if (!udp)
            {
                var before = path.Notes.Count;
                path.Live = ReadLiveGateways(processes, adapters.Values, vpn, path.Notes, path);
                path.Incomplete |= !_isCloudPcMode && path.Notes.Count > before;
                if (_isCloudPcMode && path.Live.Count > 0)
                    path.Notes.Add("Gateway sockets belong to the Remote Desktop Services process. They may serve other sessions on this host.");
                if (path.Live.Any(x => x.Kind != "Gateway"))
                    path.Notes.Add("A client connection to a possible proxy does not identify the destination behind it.");
            }
            if (path.Components.Count > 0)
                path.Notes.Add("Running components do not identify forwarding mode. Zscaler and GlobalProtect can apply per-process exclusions.");
            var routes = EnumerateForwardRoutesFast();
            if (routes.Count == 0) path.Notes.Add("Windows returned no usable route table.");
            foreach (var (destination, route) in RangeRoutes(routes, udp))
                path.Routes.Add(DescribeRoute(destination, route, adapters, vpn));
            foreach (var ip in targets)
                if (EndpointRoute(ip, adapters, vpn, path.Notes) is { } endpoint) path.Routes.Add(endpoint);
            var kinds = path.Routes.Select(r => r.Kind).Distinct().ToArray();
            path.Route = kinds.Length == 1 ? kinds[0] : kinds.Contains("VPN") ? "Mixed" : "Unknown";
        }
        catch (NetworkInformationException ex) { path.Notes.Add($"Network information unavailable: {ex.Message}"); }

        if (udp)
        {
            await CompareEgress(path);
            if (_turnProbe == null) path.Notes.Add("No validated TURN probe response. A timeout does not identify the cause.");
            try
            {
                var rules = ReadFirewallRulesFromRegistry();
                if (rules.Any(r => r.Direction.Equals("Out", StringComparison.OrdinalIgnoreCase) &&
                    r.Action.Equals("Block", StringComparison.OrdinalIgnoreCase) && r.Protocol is 17 or 256 &&
                    !FirewallRuleAnalysis.IsLoopbackOnly(r) && FirewallRuleAnalysis.PortMatches(r.RemotePort, 3478)))
                    path.Notes.Add("Potential outbound firewall restriction for UDP 3478. Rule scope and reachability are separate from routing.");
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
                path.Notes.Add($"Firewall rules unavailable: {ex.GetType().Name}");
            }
        }

        path.Verdict = path.Decide(udp, targetKnown);
        if (path.Verdict == "VPN adapter match") path.Scope = "Live";
        result.Status = path.Verdict switch
        {
            "Appears direct" => "Passed",
            "Unknown" or "Not tested" => "Info",
            _ => "Warning"
        };
        var scope = path.Scope == "Live" ? "Live Direct Stream gateway socket" : path.Endpoint == null && path.ConnectAccepted != true ? "Windows routing assessment" :
            udp ? "TURN UDP 3478 probe" : "Gateway TCP 443 probe";
        result.ResultValue = $"{scope}: {path.Verdict} (local route: {path.Route})";
        result.DetailedInfo = path.Describe();
        return result;
    }

    static readonly IPNetwork GatewayRange = IPNetwork.Parse("40.64.144.0/20");
    static readonly IPNetwork RelayRange = IPNetwork.Parse("51.5.0.0/16");
    internal static bool IsTurnEndpoint(IPAddress ip) => RelayRange.Contains(ip);
    static bool InRange(IPAddress ip, bool udp) => (udp ? RelayRange : GatewayRange).Contains(ip);

    [DllImport("iphlpapi.dll")]
    static extern int GetBestRoute(uint destination, uint source, out MIB_IPFORWARDROW route);

    static RouteEntry ToRoute(MIB_IPFORWARDROW row)
    {
        var address = new IPAddress(row.dwForwardDest);
        return new(IpToUint32(address), MaskToPrefixLen(IpToUint32(new IPAddress(row.dwForwardMask))),
            new IPAddress(row.dwForwardNextHop).ToString(), "", (int)row.dwForwardMetric1,
            address.ToString(), row.dwForwardIfIndex);
    }

    internal static void SetIpCoverage(PathEvidence path, bool ipv6, bool ipv4)
    {
        path.IpCoverage = ipv6
            ? (ipv4 ? "Dual stack: IPv4 routes only. IPv6 not assessed." : "IPv6 only: route not assessed.")
            : ipv4 ? "IPv4 routes only" : "No address resolved";
        path.Incomplete |= ipv6;
    }

    internal static string InterfaceKind(NetworkInterfaceType type, string description, bool vpn, string? device)
    {
        if (vpn) return "VPN";
        if (type is NetworkInterfaceType.Wwanpp or NetworkInterfaceType.Wwanpp2) return "Cellular";
        if (type is not (NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211)) return "Unknown";
        if (Regex.IsMatch(description, "virtual|hyper-v|vmware|vEthernet|vmxnet", RegexOptions.IgnoreCase))
            return device != null && Regex.IsMatch(device,
                @"^(VMBUS\\\{?F8615163-DF3E-46C5-913F-F2D2F965ED0E|PCI\\VEN_15AD&DEV_(07B0|0720))",
                RegexOptions.IgnoreCase) ? "VM guest" : "Unknown";
        return "Physical";
    }

    static PathRoute DescribeRoute(string target, RouteEntry? route, Dictionary<uint, NetworkInterface> adapters, HashSet<string> vpn)
    {
        if (route is not { } r || !adapters.TryGetValue(r.index, out var n))
            return new(target, "Unknown", "Unknown", route?.index ?? 0, route?.gateway ?? "Unknown");
        var kind = InterfaceKind(n.NetworkInterfaceType, n.Description, vpn.Contains(n.Id), null);
        if (kind == "Unknown" && n.NetworkInterfaceType == NetworkInterfaceType.Ethernet)
        {
            var key = $@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{n.Id}\Connection";
            try
            {
                var device = Microsoft.Win32.Registry.GetValue(key, "PnpInstanceID", null) as string;
                kind = InterfaceKind(n.NetworkInterfaceType, n.Description, false, device);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
                Console.WriteLine($"Unable to identify guest adapter {n.Name}: {ex.Message}");
            }
        }
        return new(target, kind, n.Name, r.index, r.gateway);
    }

    internal static IEnumerable<(string destination, RouteEntry? route)> RangeRoutes(List<RouteEntry> routes, bool udp)
    {
        var range = udp ? RelayRange : GatewayRange;
        var network = IpToUint32(range.BaseAddress);
        // Exclude Windows' automatic network/broadcast host routes. Explicit DNS targets are checked separately.
        var last = network | (uint.MaxValue >> range.PrefixLength);
        var boundaries = new SortedSet<uint> { network + 1, last };
        foreach (var r in routes)
        {
            if (r.prefixLen == 0) continue;
            var end = r.prefixLen == 32 ? r.dest : r.dest | (uint.MaxValue >> r.prefixLen);
            if (r.dest > network && r.dest < last) boundaries.Add(r.dest);
            if (end >= network && end < last) boundaries.Add(end + 1);
        }
        var points = boundaries.ToArray();
        for (int i = 0; i < points.Length - 1; i++)
        {
            var start = points[i];
            var best = FindBestRoute(routes, start);
            if (best is { } winner && routes.Any(r => r.index != winner.index && r.metric == winner.metric &&
                r.prefixLen == winner.prefixLen && r.dest == winner.dest)) best = null;
            yield return ($"{Uint32ToIp(start)} - {Uint32ToIp(points[i + 1] - 1)}", best);
        }
    }

    internal static string ClassifySource(IPAddress address, string? owner, string? directRanges, string? tunnelRanges)
    {
        bool? Matches(string? ranges)
        {
            bool found = false;
            foreach (var item in (ranges ?? "").Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (!IPNetwork.TryParse(item, out var range)) return null;
                found |= range.Contains(address);
            }
            return found;
        }
        if (Matches(directRanges) is not bool direct || Matches(tunnelRanges) is not bool configured)
            return "Invalid CIDR configuration";
        var tunnel = configured || Regex.IsMatch(owner ?? "", @"\b(AS22616|Zscaler|Palo Alto Networks|Prisma Access|Netskope|iboss|Forcepoint)\b", RegexOptions.IgnoreCase);
        if (direct || tunnel) return direct && tunnel ? "Conflicting" : direct ? "Direct" : "VPN/SWG";
        // Access-provider ownership supports a probe assessment, not a claim about a subscriber or application.
        if (Regex.IsMatch(owner ?? "", @"\b(AS5089|Virgin Media|Comcast Cable|Charter Communications|British Telecommunications|Sky UK|Verizon Fios|Deutsche Telekom)\b",
            RegexOptions.IgnoreCase)) return "ISP";
        if (Regex.IsMatch(owner ?? "", @"\b(AS8075|AS12076|AS8068|Microsoft Azure)\b", RegexOptions.IgnoreCase)) return "Microsoft network";
        return Regex.IsMatch(owner ?? "", @"\b(AS16509|AS396982|Amazon Web Services|Google Cloud)\b",
            RegexOptions.IgnoreCase) ? "Cloud hosting" : "Unknown";
    }

    static readonly IPNetwork[] NonPublicRanges = new[] {
        "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24",
        "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"
    }.Select(IPNetwork.Parse).ToArray();

    internal static bool PublicSource(IPAddress ip) => ip.AddressFamily == AddressFamily.InterNetwork &&
        !IsPrivateIp(ip) && !NonPublicRanges.Any(range => range.Contains(ip));

    static async Task CompareEgress(PathEvidence path)
    {
        async Task<Egress?> Observe(IPAddress? source)
        {
            string? owner = null;
            string? location = null;
            try
            {
                var geo = await FetchGeoIpAsync(source == null ? "https://ipinfo.io/json" : $"https://ipinfo.io/{source}/json",
                    TimeSpan.FromSeconds(3));
                if (source == null && geo.TryGetProperty("ip", out var ip)) IPAddress.TryParse(ip.GetString(), out source);
                foreach (var key in new[] { "org", "organization", "organization_name" })
                    if (geo.TryGetProperty(key, out var org) && org.ValueKind == JsonValueKind.String) { owner = org.GetString(); break; }
                if (owner == null && geo.TryGetProperty("connection", out var connection) && connection.ValueKind == JsonValueKind.Object &&
                    connection.TryGetProperty("org", out var name)) owner = name.GetString();
                string? Field(JsonElement obj, string key) => obj.ValueKind == JsonValueKind.Object &&
                    obj.TryGetProperty(key, out var value) && value.ValueKind is JsonValueKind.Number or JsonValueKind.String ? value.ToString() : null;
                var asn = Field(geo, "asn") ?? (geo.TryGetProperty("connection", out var conn) ? Field(conn, "asn") : null);
                if (!string.IsNullOrEmpty(asn) && owner?.StartsWith("AS", StringComparison.OrdinalIgnoreCase) != true)
                    owner = $"{(asn.StartsWith("AS", StringComparison.OrdinalIgnoreCase) ? asn : "AS" + asn)} {owner}".Trim();
                location = string.Join(", ", new[] { Field(geo, "city"), Field(geo, "country_code") ?? Field(geo, "country") }
                    .Where(s => !string.IsNullOrWhiteSpace(s)));
            }
            catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or JsonException or InvalidOperationException)
            {
                path.Notes.Add($"Egress owner lookup unavailable: {ex.GetType().Name}");
            }
            if (source == null) return null;
            return new(source.ToString(), owner, ClassifySource(source, owner,
                Environment.GetEnvironmentVariable("W365_DIRECT_CIDRS"), Environment.GetEnvironmentVariable("W365_TUNNEL_CIDRS")), location);
        }
        path.Https = await Observe(null);
        if (_turnProbe is not { Source: { } source } probe || !InRange(probe.Relay, true)) return;
        path.Notes.Add($"STUN Binding response from {probe.Relay}:3478, not a live session allocation.");
        if (!PublicSource(source))
        {
            path.Notes.Add("Non-public mapped address; no ownership lookup.");
            return;
        }
        path.Turn = await Observe(source);
        path.EgressContext = path.Turn?.Classification switch
        {
            "Microsoft network" when _isCloudPcMode => "A Microsoft exit is common on Cloud PCs. Confirm the expected Azure egress range; ownership alone cannot verify bypass.",
            "Microsoft network" or "Cloud hosting" => "A cloud network owns this exit. It may also host a security service.",
            "Unknown" => "The exit is not classified. Compare it with your network team's known direct and tunnel ranges.",
            "Direct" => "The TURN probe used a configured direct exit range.",
            _ => null
        };
        if (path.Https != null)
            path.Notes.Add((path.Https.Address == path.Turn?.Address ? "Same" : "Different") +
                " HTTPS and UDP addresses. NAT pools and shared egress can obscure routing. HTTPS is not gateway egress.");
    }
}
