using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Text.Json;

namespace W365LocalScanner.Tests;

[TestClass]
public class SessionEvidenceTests
{
    static readonly DateTime Start = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    [TestMethod]
    public void TransportRequiresTheCorrectProviderEventAndType()
    {
        foreach (var id in new[] { 138, 141, 142, 143, 1103 })
            Assert.IsNull(SessionEvidence.Decode("RdpCoreTS", id, Start, null, "UDP"));
        Assert.IsNull(SessionEvidence.Decode("RDPClient", 135, Start, null, "UDP"));
        Assert.IsNull(SessionEvidence.Decode("RdpCoreTS", 135, Start, "UDP", "unknown"));
        Assert.AreEqual("tcp", SessionEvidence.Decode("RdpCoreTS", 135, Start, null, "TCP")?.Kind);
        Assert.AreEqual("udp", SessionEvidence.Decode("RdpCoreCDV", 135, Start, null, "UDP")?.Kind);
        Assert.AreEqual("relay", SessionEvidence.Decode("RdpCoreCDV", 135, Start, null, "UDP (Relay)")?.Kind);
    }

    [TestMethod]
    public void RelayRequestIsNotASelectedTransport()
    {
        var attempt = SessionEvidence.Decode("RdpCoreTS", 289, Start, "51.5.0.3", "3478")!;
        Assert.AreEqual("attempt", attempt.Kind);
        StringAssert.Contains(attempt.Message, "51.5.0.3:3478");
        foreach (var (address, port) in new[] { ("51.5.0.3", "443"), ("10.0.0.1", "3478"), ("private.example", "3478") })
            Assert.IsFalse(SessionEvidence.Decode("RdpCoreTS", 289, Start, address, port)!.Message.Contains(address));
    }

    [TestMethod]
    public void LatestActivitySupersedesEarlierSuccess()
    {
        SessionSignal Client(int id) => SessionEvidence.Decode("RDPClient", id, Start)!;
        Assert.AreEqual("connected", Client(1025).Kind);
        Assert.AreEqual("attempt", Client(1102).Kind);
        Assert.AreEqual("udp", Client(1103).Kind);
        Assert.AreEqual("failure", Client(1104).Kind);
        foreach (var id in new[] { 1105, 1026 })
            StringAssert.Contains(SessionEvidence.Summary([Client(1103), Client(id)]), Client(id).Message);
    }

    [TestMethod]
    public void CorrelationIsBoundedAndDoesNotChangeProbeSeverity()
    {
        foreach (int id in new[] { 21, 24, 25 })
        {
            var signal = SessionEvidence.Decode("LocalSessionManager", id, Start.AddSeconds(20), "private-user")!;
            var events = new List<WatchEvent>
            {
                new() { Track = "route", Kind = "anomaly", Timestamp = Start.AddSeconds(4) },
                new() { Track = "sockets", Kind = "context", Timestamp = signal.Timestamp }
            };
            SessionEvidence.AddTimeline(events, [signal], Start);
            Assert.IsFalse(events.Single(e => e.Track == "session").Message.Contains("sampled"));
            events = [new() { Track = "vpnAdapter", Timestamp = Start.AddSeconds(35) }];
            SessionEvidence.AddTimeline(events, [signal], Start);
            Assert.AreEqual("info", events[0].Severity);
            StringAssert.Contains(events[0].Message, "VPN adapter change");
            StringAssert.Contains(events[0].Message, "does not establish cause");
            var json = JsonSerializer.Serialize(new WatchOutput { SessionSignals = [signal], Events = events }, ScanJsonContext.Default.WatchOutput);
            Assert.IsFalse(json.Contains("private-user"));
            StringAssert.Contains(json, "\"sessionSignals\"");
        }
    }

    [TestMethod]
    public void HostRequiresRunningServicePidAndClientRequiresRecognisedProcess()
    {
        Dictionary<int, string> processes = new() { [1] = "svchost", [2] = "svchost", [3] = "msrdc" };
        Assert.AreEqual(0, Program.SelectSessionOwners(processes, true, null).Count);
        Assert.AreEqual(2, Program.SelectSessionOwners(processes, true, 2).Single().Key);
        Assert.AreEqual(3, Program.SelectSessionOwners(processes, false, 2).Single().Key);
    }
}
