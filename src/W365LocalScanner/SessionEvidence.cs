// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Net;

namespace W365LocalScanner;

internal record SessionSignal(DateTime Timestamp, string Source, int EventId, string Kind, string Message);

internal static class SessionEvidence
{
    const string Client = "RDPClient";
    const string Lifecycle = "LocalSessionManager";
    const string Core = "RdpCoreTS";
    const string Cloud = "RdpCoreCDV";

    internal static SessionSignal? Decode(string source, int id, DateTime timestamp, string? first = null, string? second = null)
    {
        SessionSignal Signal(string kind, string message) => new(timestamp, source, id, kind, message);
        if (source == Client)
            return id switch
            {
                1024 => Signal("attempt", "Client connection started."),
                1025 => Signal("connected", "Client connected."),
                1026 => Signal("disconnect", "Client disconnected."),
                1102 => Signal("attempt", "Client requested multi-transport."),
                1103 => Signal("udp", "Client established multi-transport. Relay use is unknown."),
                1104 => Signal("failure", "Client could not establish multi-transport."),
                1105 => Signal("ended", "Client multi-transport ended."),
                _ => null
            };
        if (source == Lifecycle)
            return id switch
            {
                21 => Signal("signIn", "Remote session sign-in succeeded."),
                24 => Signal("disconnect", "Session disconnected."),
                25 => Signal("reconnect", "Session reconnected."),
                _ => null
            };
        if (source is not (Core or Cloud)) return null;
        // Event 135's second field is TransportType. Neither the event ID alone nor
        // the presence of a UDP listener establishes which transport was selected.
        if (id == 135)
            return second?.Trim().ToUpperInvariant() switch
            {
                "UDP (RELAY)" or "UDP (TURN)" => Signal("relay", "Windows reported UDP via a relay."),
                "UDP" or "UDP (PRIVATE NETWORK)" => Signal("udp", "Windows reported UDP transport."),
                "TCP" => Signal("tcp", "Windows reported TCP transport."),
                _ => null
            };
        if (id == 136) return Signal("failure", "Multi-transport failed. Windows reported TCP fallback.");
        if (id == 289)
        {
            if (second == "3478" && IPAddress.TryParse(first, out var ip) && Program.IsTurnEndpoint(ip))
                return Signal("attempt", $"UDP request to {ip}:3478 in the TURN range. Selection not confirmed.");
            return Signal("attempt", "UDP reverse connection requested.");
        }
        if (id == 290) return Signal("udp", "Windows reported a successful UDP reverse connection.");
        if (id == 291) return Signal("failure", "UDP reverse connection failed.");
        return null;
    }

    internal static List<SessionSignal> Read(bool host, DateTime start, DateTime end, List<string> notes)
    {
        var signals = new List<SessionSignal>();
        if (host)
        {
            ReadChannel(Cloud, "RemoteDesktopServices", [135, 136, 289, 290, 291]);
            ReadChannel(Core, "RemoteDesktopServices", [135, 136, 289, 290, 291]);
            ReadChannel(Lifecycle, "TerminalServices", [21, 24, 25]);
        }
        else ReadChannel(Client, "TerminalServices", [1024, 1025, 1026, 1102, 1103, 1104, 1105]);
        return signals.OrderBy(s => s.Timestamp).ToList();

        void ReadChannel(string source, string family, int[] ids)
        {
            var name = $"Microsoft-Windows-{family}-{source}/Operational";
            var filter = string.Join(" or ", ids.Select(id => $"EventID={id}"));
            var provider = source == Client ? "ClientActiveXCore" : source;
            var query = $"*[System[Provider[@Name='Microsoft-Windows-{family}-{provider}'] and ({filter}) and TimeCreated[@SystemTime >= '{start:O}' and @SystemTime <= '{end:O}']]]";
            try
            {
                using var reader = new EventLogReader(new EventLogQuery(name, PathType.LogName, query) { ReverseDirection = true });
                using var process = Process.GetCurrentProcess();
                int session = process.SessionId;
                for (int i = 0; ; i++)
                {
                    using var entry = reader.ReadEvent();
                    if (entry == null) break;
                    if (i == 512) { notes.Add($"{source}: only the latest 512 records were checked."); break; }
                    if (entry.TimeCreated?.ToUniversalTime() is not DateTime time || time < start || time > end) continue;
                    // Do not export event descriptions, usernames, target names or connection identifiers.
                    var fields = entry.Properties;
                    var second = fields.ElementAtOrDefault(1)?.Value?.ToString();
                    if (source == Lifecycle && session != 0 && (!int.TryParse(second, out int id) || session != id)) continue;
                    if (Decode(source, entry.Id, time, fields.FirstOrDefault()?.Value?.ToString(), second) is { } signal)
                        signals.Add(signal);
                }
            }
            catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                notes.Add($"{source} unavailable: {ex.Message}");
            }
        }
    }

    internal static string Summary(IEnumerable<SessionSignal> signals)
    {
        var latest = signals.LastOrDefault();
        return latest == null ? "No recent session events recorded" :
            $"Last observation ({latest.Timestamp:HH:mm:ss} UTC): {latest.Message}";
    }

    internal static void AddTimeline(List<WatchEvent> events, List<SessionSignal> signals, DateTime start)
    {
        var changes = events.Where(e => e.Track is "vpnAdapter" or "agents" || (e.Track == "route" && e.Kind == "anomaly"))
            .OrderBy(e => e.Timestamp).ToArray();
        foreach (var signal in signals)
        {
            var message = $"{signal.Message} ({signal.Source} {signal.EventId})";
            if (signal.Kind is "signIn" or "disconnect" or "reconnect" or "failure" or "ended")
            {
                var change = changes.MinBy(e => Math.Abs((signal.Timestamp - e.Timestamp).TotalSeconds));
                if (change != null && Math.Abs((signal.Timestamp - change.Timestamp).TotalSeconds) <= 15)
                {
                    var delta = (change.Timestamp - signal.Timestamp).TotalSeconds;
                    var label = change.Track switch
                    {
                        "vpnAdapter" => "VPN adapter change",
                        "agents" => "network software change",
                        _ => "route change"
                    };
                    message += $" A {label} was sampled {Math.Abs(delta):0.0}s {(delta > 0 ? "later" : "earlier")}. Timing alone does not establish cause.";
                }
            }
            events.Add(new WatchEvent
            {
                Kind = "context", Track = "session", Timestamp = signal.Timestamp,
                ElapsedSeconds = Math.Round((signal.Timestamp - start).TotalSeconds, 1), Message = message
            });
        }
        events.Sort((a, b) => a.Timestamp.CompareTo(b.Timestamp));
    }
}
