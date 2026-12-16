// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace W365LocalScanner;

internal record UdpBinding(int Pid, string Process, string Local);
internal record WindowsPath(PathRoute? Gateway, PathRoute? Relay, List<LiveGateway> Live, List<string> Notes)
{
    public List<UdpBinding> UdpBindings { get; init; } = [];
    public string? RunningAgents { get; init; }
}

partial class Program
{
    static async Task<IPAddress?> RefreshWatchAddress(string host)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            return (await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, cts.Token)).FirstOrDefault();
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException)
        {
            Console.WriteLine($"Session Watch: cannot refresh {host}: {ex.Message}");
            return null;
        }
    }

    static Dictionary<uint, NetworkInterface> ActiveInterfaces() => NetworkInterface.GetAllNetworkInterfaces()
        .Where(n => n.OperationalStatus == OperationalStatus.Up && n.Supports(NetworkInterfaceComponent.IPv4))
        .ToDictionary(n => (uint)n.GetIPProperties().GetIPv4Properties().Index);

    static PathRoute? EndpointRoute(IPAddress? ip, Dictionary<uint, NetworkInterface> adapters, HashSet<string> vpn, List<string> notes)
    {
        if (ip == null) return null;
        var error = GetBestRoute(BitConverter.ToUInt32(ip.GetAddressBytes()), 0, out var winner);
        if (error != 0) notes.Add($"Windows route lookup for {ip} failed ({error}).");
        return DescribeRoute(ip.ToString(), error == 0 ? ToRoute(winner) : null, adapters, vpn);
    }

    internal static WindowsPath SampleWindowsPath(IPAddress? gateway, IPAddress? relay)
    {
        var notes = new List<string>();
        try
        {
            var adapters = ActiveInterfaces();
            var vpn = FindVpnAdapters().Select(n => n.Id).ToHashSet();
            var processes = RunningNetworkProcesses();
            var owners = SessionOwners(processes, notes);
            return new(EndpointRoute(gateway, adapters, vpn, notes), EndpointRoute(relay, adapters, vpn, notes),
                ReadLiveGateways(processes, adapters.Values, vpn, notes, _gatewayPath?.PathEvidence, owners), notes)
            {
                UdpBindings = ReadUdpBindings(owners, notes),
                RunningAgents = string.Join(", ", _networkStackAgents
                    .Where(a => processes.Values.Contains(a.proc, StringComparer.OrdinalIgnoreCase))
                    .Select(a => a.label).Distinct().Order())
            };
        }
        catch (NetworkInformationException ex) { return new(null, null, [], [ex.Message]); }
    }

    [StructLayout(LayoutKind.Sequential)]
    struct ProxyInfo
    {
        internal uint AccessType;
        internal IntPtr Proxy, Bypass;
    }

    [DllImport("winhttp.dll", SetLastError = true)]
    static extern bool WinHttpGetDefaultProxyConfiguration(out ProxyInfo info);

    [DllImport("kernel32.dll")]
    static extern IntPtr GlobalFree(IntPtr value);

    [StructLayout(LayoutKind.Sequential)]
    struct UserProxyConfig
    {
        internal int AutoDetect;
        internal IntPtr ConfigUrl, Proxy, Bypass;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct AutoProxyOptions
    {
        internal uint Flags, DetectFlags;
        internal IntPtr ConfigUrl, Reserved;
        internal uint ReservedFlags;
        internal int AutoLogon;
    }

    [DllImport("winhttp.dll", SetLastError = true)]
    static extern bool WinHttpGetIEProxyConfigForCurrentUser(out UserProxyConfig config);

    [DllImport("winhttp.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern IntPtr WinHttpOpen(string agent, uint access, IntPtr proxy, IntPtr bypass, uint flags);

    [DllImport("winhttp.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern bool WinHttpGetProxyForUrl(IntPtr session, string url, ref AutoProxyOptions options, out ProxyInfo info);

    [DllImport("winhttp.dll")]
    static extern bool WinHttpCloseHandle(IntPtr handle);

    static string? ResolveAutomaticProxy(Uri target)
    {
        if (!WinHttpGetIEProxyConfigForCurrentUser(out var config))
            return $"Settings unavailable ({Marshal.GetLastWin32Error()})";
        IntPtr session = IntPtr.Zero;
        try
        {
            bool pac = config.ConfigUrl != IntPtr.Zero;
            if (!pac && config.AutoDetect == 0) return null;
            session = WinHttpOpen("W365LocalScanner", 1, IntPtr.Zero, IntPtr.Zero, 0);
            if (session == IntPtr.Zero) return $"Unavailable ({Marshal.GetLastWin32Error()})";
            // Use the configured script or WPAD (DHCP + DNS), never supply credentials.
            var options = new AutoProxyOptions
            {
                Flags = pac ? 2u : 1u, DetectFlags = pac ? 0u : 3u, ConfigUrl = config.ConfigUrl
            };
            if (!WinHttpGetProxyForUrl(session, target.AbsoluteUri, ref options, out var info))
            {
                var error = Marshal.GetLastWin32Error();
                return !pac && error == 12180 ? "No WPAD configuration found" : $"Resolution failed ({error})";
            }
            return ReadProxyDecision(target, info);
        }
        finally
        {
            if (session != IntPtr.Zero) WinHttpCloseHandle(session);
            if (config.ConfigUrl != IntPtr.Zero) GlobalFree(config.ConfigUrl);
            if (config.Proxy != IntPtr.Zero) GlobalFree(config.Proxy);
            if (config.Bypass != IntPtr.Zero) GlobalFree(config.Bypass);
        }
    }

    internal static string ConnectStatus(string line)
    {
        var match = Regex.Match(line, @"^HTTP/1\.[01] +([0-9]{3})(?: |$)");
        if (!match.Success) return "Invalid HTTP response";
        return match.Groups[1].Value switch
        {
            "407" => "Authentication required (407)",
            "403" => "Forbidden (403)",
            var code when code[0] == '2' => "Accepted",
            var code => $"HTTP {code}"
        };
    }

    internal static string MachineProxy(Uri target, string? setting, string? bypass)
    {
        foreach (var rule in (bypass ?? "").Split([';', ',', ' '], StringSplitOptions.RemoveEmptyEntries))
        {
            if (rule.Equals("<local>", StringComparison.OrdinalIgnoreCase) && !target.Host.Contains('.')) return "Direct";
            var pattern = "^" + Regex.Escape(rule).Replace("\\*", ".*") + "$";
            if (Regex.IsMatch(rule.Contains(':') ? $"{target.Host}:{target.Port}" : target.Host,
                pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)) return "Direct";
        }
        var items = (setting ?? "").Split([';', ' '], StringSplitOptions.RemoveEmptyEntries);
        var entry = items.FirstOrDefault(x => x.StartsWith("https=", StringComparison.OrdinalIgnoreCase))?[6..]
            ?? items.FirstOrDefault(x => !x.Contains('='));
        if (entry == null) return items.Length == 0 ? "Unknown" : "Direct";
        return Uri.TryCreate(entry.Contains("://") ? entry : $"http://{entry}", UriKind.Absolute, out var uri)
            && uri.Scheme is "http" or "https" ? SafeProxy(uri) : "Unknown";
    }

    static string SafeProxy(Uri uri) => $"{uri.Scheme}://{uri.Host}:{uri.Port}";

    static string StaticWinHttp(Uri target, List<string> notes)
    {
        if (!WinHttpGetDefaultProxyConfiguration(out var info))
        {
            notes.Add($"WinHTTP settings unavailable ({Marshal.GetLastWin32Error()}).");
            return "Unknown";
        }
        return ReadProxyDecision(target, info);
    }

    static string ReadProxyDecision(Uri target, ProxyInfo info)
    {
        try
        {
            return info.AccessType switch
            {
                1 => "Direct",
                3 => MachineProxy(target, Marshal.PtrToStringUni(info.Proxy), Marshal.PtrToStringUni(info.Bypass)),
                _ => "Unknown"
            };
        }
        finally
        {
            if (info.Proxy != IntPtr.Zero) GlobalFree(info.Proxy);
            if (info.Bypass != IntPtr.Zero) GlobalFree(info.Bypass);
        }
    }

    static async Task InspectProxy(PathEvidence path, Uri target)
    {
        path.WinHttp = StaticWinHttp(target, path.Notes);
        try
        {
            path.AutoProxy = await Task.Run(() => ResolveAutomaticProxy(target)).WaitAsync(TimeSpan.FromSeconds(8));
        }
        catch (TimeoutException) { path.AutoProxy = "Timed out"; }
        var settings = InspectRdpClientProxyConfig();
        path.Incomplete |= settings.Any(s => !s.StartsWith("mstsc RDGClientTransport: Auto", StringComparison.Ordinal));
        path.Notes.AddRange(settings);
        var variables = new[] { "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "ALL_PROXY" }
            .Where(k => !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(k))).ToArray();
        if (variables.Length > 0) path.Notes.Add("Environment settings (names only): " + string.Join(", ", variables));

        async Task<Uri?> Resolve(string label, Func<IWebProxy> provider)
        {
            try
            {
                var proxy = await Task.Run(() =>
                {
                    var p = provider();
                    return p.IsBypassed(target) ? target : p.GetProxy(target) ?? target;
                }).WaitAsync(TimeSpan.FromSeconds(8));
                return proxy;
            }
            catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or WebException or UriFormatException or HttpRequestException)
            {
                path.Notes.Add($"{label} resolution unavailable: {ex.GetType().Name}");
                return null;
            }
        }
        string Decision(Uri? proxy) => proxy == null ? "Unknown" : proxy == target ? "Direct" : SafeProxy(proxy);
        path.SystemProxy = Decision(await Resolve("User/PAC", WebRequest.GetSystemWebProxy));
        var selected = await Resolve("Scanner", () => HttpClient.DefaultProxy);
        path.Proxy = Decision(selected);
        if (selected == null || selected == target) return;
        if (selected.IsLoopback)
        {
            path.Notes.Add("Local proxy selected. Its upstream forwarding decision is not visible here.");
            var owner = LocalListenerOwner(selected.Port, TcpOwners(path.Notes), RunningNetworkProcesses());
            if (owner != null) path.Components.Add($"Local listener: {owner}");
        }
        if (selected.Scheme != "http")
        {
            path.Notes.Add("Manual CONNECT check not applicable to this proxy scheme.");
            return;
        }
        path.ConnectOutcome = await ProbeProxyConnectAsync(selected, target.Host, target.Port, TimeSpan.FromSeconds(5));
        path.ConnectAccepted = path.ConnectOutcome == "Accepted";
        path.Notes.Add("CONNECT tests the scanner only, without proxy authentication.");
    }

    static Dictionary<int, string> RunningNetworkProcesses()
    {
        var names = _networkStackAgents.Select(a => a.proc).Where(s => s.Length > 0)
            .Concat(["msrdc", "msrdcw", "mstsc", "WindowsApp", "netskope", "forcepoint"]);
        var processes = new Dictionary<int, string>();
        var known = names.ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                try
                {
                    if (known.TryGetValue(process.ProcessName, out var name)) processes[process.Id] = name;
                }
                catch (InvalidOperationException) when (process.HasExited) { continue; }
            }
        }
        return processes;
    }

    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int family, int tableClass, uint reserved);

    // MIB_TCPROW_OWNER_PID ports occupy the first two bytes in network byte order.
    [StructLayout(LayoutKind.Sequential)]
    struct TcpOwner
    {
        internal uint State, LocalAddress, LocalPort, RemoteAddress, RemotePort;
        internal int Pid;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct UdpOwner
    {
        internal uint LocalAddress, LocalPort;
        internal int Pid;
    }

    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool sort, int family, int tableClass, uint reserved);

    static List<UdpBinding> ReadUdpBindings(Dictionary<int, string> owners, List<string> notes)
    {
        if (owners.Count == 0) return [];
        var bindings = new List<UdpBinding>();
        foreach (var row in OwnerTable<UdpOwner>(GetExtendedUdpTable, 1, "UDP", notes))
        {
            if (!owners.TryGetValue(row.Pid, out var name)) continue;
            var address = new IPAddress(row.LocalAddress);
            if (IPAddress.IsLoopback(address)) continue;
            bindings.Add(new(row.Pid, name, $"{address}:{Port(row.LocalPort)}"));
        }
        return bindings;
    }

    static int Port(uint port) => (ushort)IPAddress.NetworkToHostOrder((short)port);

    static IEnumerable<TcpOwner> TcpOwners(List<string> notes) =>
        OwnerTable<TcpOwner>(GetExtendedTcpTable, 5, "TCP", notes);

    delegate uint ReadTable(IntPtr table, ref int size, bool sort, int family, int tableClass, uint reserved);

    static IEnumerable<T> OwnerTable<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors |
        DynamicallyAccessedMemberTypes.NonPublicConstructors)] T>(ReadTable read, int tableClass, string protocol, List<string> notes) where T : unmanaged
    {
        int size = 0;
        const int ipv4 = 2;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            var buffer = size == 0 ? IntPtr.Zero : Marshal.AllocHGlobal(size);
            try
            {
                var error = read(buffer, ref size, false, ipv4, tableClass, 0);
                if (error == 122) continue;
                if (error != 0 || buffer == IntPtr.Zero)
                {
                    notes.Add($"{protocol} ownership unavailable ({error}).");
                    yield break;
                }
                var count = Marshal.ReadInt32(buffer);
                for (int i = 0; i < count; i++)
                    yield return Marshal.PtrToStructure<T>(buffer + 4 + i * Marshal.SizeOf<T>());
                yield break;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        notes.Add($"{protocol} table changed during sampling; no reliable snapshot.");
    }

    static string? LocalListenerOwner(int port, IEnumerable<TcpOwner> sockets, Dictionary<int, string> processes)
    {
        var owners = sockets.Where(r => r.State == 2 && Port(r.LocalPort) == port &&
            (r.LocalAddress == 0 || IPAddress.IsLoopback(new IPAddress(r.LocalAddress)))).Select(r => r.Pid).Distinct().ToArray();
        return owners.Length == 1 ? processes.GetValueOrDefault(owners[0]) : null;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr OpenSCManager(string? machine, string? database, uint access);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr OpenService(IntPtr manager, string name, uint access);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool QueryServiceStatusEx(IntPtr service, int level, out ServiceStatus status, int length, out int needed);

    [StructLayout(LayoutKind.Sequential)]
    struct ServiceStatus
    {
        internal int Type, State, Controls, Error, ServiceError, Checkpoint, WaitHint, Pid, Flags;
    }

    [DllImport("advapi32.dll")]
    static extern bool CloseServiceHandle(IntPtr handle);

    internal static int? TermServicePid(List<string> notes)
    {
        // Only request SC_MANAGER_CONNECT and SERVICE_QUERY_STATUS. Never match svchost by name.
        var manager = OpenSCManager(null, null, 1);
        var service = manager == IntPtr.Zero ? IntPtr.Zero : OpenService(manager, "TermService", 4);
        try
        {
            if (service == IntPtr.Zero || !QueryServiceStatusEx(service, 0, out var status, Marshal.SizeOf<ServiceStatus>(), out _))
                notes.Add($"Remote Desktop Services status unavailable ({Marshal.GetLastWin32Error()}).");
            else if (status.State == 4 && status.Pid > 0) return status.Pid;
            else notes.Add("Remote Desktop Services is not running.");
            return null;
        }
        finally
        {
            if (service != IntPtr.Zero) CloseServiceHandle(service);
            if (manager != IntPtr.Zero) CloseServiceHandle(manager);
        }
    }

    static Dictionary<int, string> SessionOwners(Dictionary<int, string> processes, List<string> notes) =>
        SelectSessionOwners(processes, _isCloudPcMode, _isCloudPcMode ? TermServicePid(notes) : null);

    internal static Dictionary<int, string> SelectSessionOwners(Dictionary<int, string> processes, bool host, int? servicePid)
    {
        if (host)
            return servicePid is int pid && pid > 0 ? new() { [pid] = "TermService" } : [];
        return processes.Where(p => p.Value is "msrdc" or "msrdcw" or "mstsc" or "WindowsApp")
            .ToDictionary(p => p.Key, p => p.Value);
    }

    static List<LiveGateway> ReadLiveGateways(Dictionary<int, string> processes, IEnumerable<NetworkInterface> adapters,
        HashSet<string> vpn, List<string> notes, PathEvidence? path = null, Dictionary<int, string>? owners = null)
    {
        var live = new List<LiveGateway>();
        owners ??= SessionOwners(processes, notes);
        if (owners.Count == 0) return live;
        var sockets = TcpOwners(notes).ToArray();
        var proxies = new[] { path?.Proxy, path?.SystemProxy, path?.WinHttp, path?.AutoProxy }
            .Select(s => Uri.TryCreate(s, UriKind.Absolute, out var uri) ? uri : null).OfType<Uri>().ToArray();
        foreach (var row in sockets)
        {
            if (row.State != 5 || !owners.TryGetValue(row.Pid, out var process)) continue;
            var remote = new IPAddress(row.RemoteAddress);
            var port = Port(row.RemotePort);
            var loopback = IPAddress.IsLoopback(remote);
            var listener = loopback ? LocalListenerOwner(port, sockets, processes) : null;
            var configured = proxies.Any(p => p.Port == port && (p.Host == remote.ToString() || loopback && p.IsLoopback));
            var kind = ClassifyClientPeer(remote, port, configured, listener);
            if (_isCloudPcMode && kind != "Gateway") continue;
            if (kind == null) continue;
            var local = new IPAddress(row.LocalAddress);
            var matches = adapters.Where(n => n.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(local))).ToArray();
            var adapter = matches.Length == 1 ? matches[0] : null;
            live.Add(new(process, row.Pid, $"{local}:{Port(row.LocalPort)}", $"{remote}:{port}",
                adapter?.Name ?? "Unknown", adapter != null && vpn.Contains(adapter.Id), kind, listener));
        }
        return live;
    }

    internal static string? ClassifyClientPeer(IPAddress remote, int port, bool configured, string? listener)
    {
        if (configured) return "Configured proxy";
        if (port == 443 && InRange(remote, false)) return "Gateway";
        if (IPAddress.IsLoopback(remote) && listener != null && _networkStackAgents.Any(a =>
                a.proc.Equals(listener, StringComparison.OrdinalIgnoreCase))) return "Local agent";
        return null;
    }
}
