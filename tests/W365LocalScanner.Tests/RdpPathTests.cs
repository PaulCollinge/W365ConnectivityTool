using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Net;
using System.Text.Json;

namespace W365LocalScanner.Tests;

[TestClass]
public sealed class RdpPathTests
{
    [TestMethod]
    public void RouteSweepKeepsTransportBoundariesAndFindsPartialCapture()
    {
        var routes = new List<Program.RouteEntry>
        {
            new(0, 0, "", "", 1, "", 2),
            new(0x33058000, 17, "", "", 20, "", 3),
            new(0x33058000, 17, "", "", 10, "", 4),
            new(0x33058001, 32, "", "", 30, "", 2),
            new(0x3305ffff, 32, "", "", 1, "", 8)
        };
        Assert.AreEqual(2u, Program.RangeRoutes(routes, false).Single().route?.index);
        CollectionAssert.AreEqual(new uint[] { 2, 4, 2, 4 },
            Program.RangeRoutes(routes, true).Select(x => x.route!.Value.index).ToArray());
        routes.Add(new(0, 0, "", "", 1, "", 5));
        Assert.IsNull(Program.RangeRoutes(routes, false).Single().route);
        Assert.IsNull(Program.RangeRoutes([], true).Single().route);
    }

    [TestMethod]
    public void NeitherAgentNorStaticProxyProvesCaptureOrBypass()
    {
        var path = new PathEvidence { Host = "gateway", Route = "Physical", Proxy = "Direct",
            SystemProxy = "Direct", WinHttp = "http://proxy:8080" };
        Assert.AreEqual("Unknown", path.Decide(false, true));
        path.WinHttp = "Direct";
        path.Notes.Add("NO_PROXY");
        Assert.AreEqual("Likely bypassed", path.Decide(false, true));
        path.Components.AddRange(["GlobalProtect", "Zscaler Tunnel"]);
        Assert.AreEqual("Unknown", path.Decide(false, true));
        Assert.AreEqual("Unknown", path.Decide(true, true));
        path.Route = "Unknown";
        Assert.AreEqual("Unknown", path.Decide(true, false));
        path.Proxy = "http://localhost:1234";
        Assert.AreEqual("Likely tunnelled", path.Decide(false, true));
        path.ConnectAccepted = true;
        Assert.AreEqual("Confirmed proxy", path.Decide(false, true));
        Assert.AreEqual("Unknown", path.Decide(true, true));
    }

    [TestMethod]
    public void ProxyUsesHttpsExclusionsAndNeverExportsCredentials()
    {
        var target = new Uri("https://rdgateway.example.org");
        const string config = "http=proxy:80;https=user:password@localhost:9000";
        Assert.AreEqual("Direct", Program.MachineProxy(target, config, "<local>;*.example.org"));
        Assert.AreEqual("Direct", Program.MachineProxy(target, config, "*.example.org:443"));
        Assert.AreEqual("http://localhost:9000", Program.MachineProxy(target, config, "*.example.net"));
        Assert.AreEqual("Direct", Program.MachineProxy(target, "http=proxy:80", null));
    }

    [TestMethod]
    public void SharedEgressAndCloudOwnershipDoNotProveBypass()
    {
        var ip = IPAddress.Parse("20.10.1.2");
        const string range = "20.10.0.0/16";
        Assert.AreEqual("Unknown", Program.ClassifySource(ip, "Microsoft Corporation", null, null));
        Assert.AreEqual("Conflicting", Program.ClassifySource(ip, "Zscaler", range, null));
        Assert.AreEqual("VPN/SWG", Program.ClassifySource(ip, null, null, range));
        Assert.AreEqual("Invalid CIDR configuration", Program.ClassifySource(ip, null, range, "invalid"));
        var path = new PathEvidence { Route = "Physical", Host = "relay" };
        path.Turn = path.Https = new(ip.ToString(), null, "Unknown");
        Assert.AreEqual("Unknown", path.Decide(true, true));
        path.Turn = new(ip.ToString(), null, Program.ClassifySource(ip, null, range, null));
        Assert.AreEqual("Likely bypassed", path.Decide(true, true));
        Assert.AreEqual("Unknown", path.Decide(true, false));
        path.Route = "Mixed";
        Assert.AreEqual("Mixed routes", path.Decide(true, true));
    }

    [TestMethod]
    public void LiveAdapterMatchIsSeparateFromScannerProxyAndUdp()
    {
        var path = new PathEvidence { ConnectAccepted = true, Host = "gateway" };
        path.Live.Add(new("msrdc", 1, "local", "remote", "GlobalProtect", true));
        Assert.AreEqual("VPN adapter match", path.Decide(false, true));
        Assert.AreEqual("Unknown", path.Decide(true, true));
    }

    [TestMethod]
    public void NonPublicMappedAddressesAreNotSubmittedForOwnershipLookup()
    {
        foreach (var ip in new[] { "100.64.1.2", "198.18.1.1", "169.254.1.1", "10.1.1.1", "192.0.2.5", "::1" })
            Assert.IsFalse(Program.PublicSource(IPAddress.Parse(ip)), ip);
        Assert.IsTrue(Program.PublicSource(IPAddress.Parse("20.10.1.2")));
    }

    [TestMethod]
    public void NativeWatchSnapshotAndScanEvidenceSerializeWithoutReflection()
    {
        var native = Program.SampleWindowsPath(IPAddress.Loopback, IPAddress.Loopback);
        Assert.AreEqual("127.0.0.1", native.Gateway?.Destination);
        Assert.IsTrue(native.Relay?.InterfaceIndex > 0, string.Join(", ", native.Notes));
        var watch = JsonSerializer.Serialize(new WatchSample { WindowsPath = native }, ScanJsonContext.Default.WatchSample);
        StringAssert.Contains(watch, "\"windowsPath\"");
        var evidence = new PathEvidence();
        evidence.Routes.Add(native.Gateway!);
        var json = JsonSerializer.Serialize(new TestResult { PathEvidence = evidence }, ScanJsonContext.Default.TestResult);
        using var doc = JsonDocument.Parse(json);
        Assert.AreEqual("127.0.0.1", doc.RootElement.GetProperty("pathEvidence").GetProperty("routes")[0].GetProperty("destination").GetString());
    }
}
