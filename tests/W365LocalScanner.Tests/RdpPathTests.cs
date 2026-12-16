using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;

namespace W365LocalScanner.Tests;

[TestClass]
public sealed class RdpPathTests
{
    [TestMethod]
    public void DnsTimingCannotHidePartialFailures()
    {
        Assert.AreEqual("Warning", Program.DnsTimingStatus(1, 5, 10));
        Assert.AreEqual("Failed", Program.DnsTimingStatus(4, 5, 1001));
        Assert.AreEqual("Passed", Program.DnsTimingStatus(5, 5, 500));
    }

    [TestMethod]
    public void DnsAnswersDistinguishPrivateAndUnassessedFromUnusable()
    {
        foreach (var address in new[] { "127.0.0.1", "::1", "fe80::1", "169.254.1.2", "0.0.0.0" })
            Assert.AreEqual("Failed", Program.AssessDnsAnswer(IPAddress.Parse(address), true).Status);
        foreach (var address in new[] { "10.0.0.1", "fd00::1", "2001:db8::1" })
            Assert.AreEqual("Info", Program.AssessDnsAnswer(IPAddress.Parse(address), true).Status);
        Assert.AreEqual("Warning", Program.AssessDnsAnswer(IPAddress.Parse("40.1.2.3"), true).Status);
        Assert.AreEqual("Passed", Program.AssessDnsAnswer(IPAddress.Parse("40.64.144.2"), true).Status);
    }

    [TestMethod]
    public void MissingLocationsDoNotImplyNearestRelay()
    {
        var summary = Program.ProbeLocations(5000, null, 20);
        StringAssert.Contains(summary, "5000 km");
        StringAssert.Contains(summary, "20 ms");
        StringAssert.Contains(summary, "TURN (DNS) unknown");
        StringAssert.Contains(Program.ProbeLocations(null, 100, null), "Gateway unknown");
    }

    static PathEvidence Gateway() => new()
    {
        Host = "gateway", Endpoint = "40.64.144.1", RttMs = 10, Route = "Physical",
        Proxy = "Direct", WinHttp = "Direct", SystemProxy = "Direct"
    };

    [TestMethod]
    public void OnlyRecognisedGuestDevicesOrCellularMayUseStandardRoutes()
    {
        const string nic = "Microsoft Hyper-V Network Adapter";
        const string device = @"VMBUS\{F8615163-DF3E-46C5-913F-F2D2F965ED0E}\instance";
        var path = Gateway();
        path.Route = Program.InterfaceKind(NetworkInterfaceType.Ethernet, nic, false, null);
        Assert.AreEqual("Unknown", path.Decide(false, true));
        path.Route = Program.InterfaceKind(NetworkInterfaceType.Ethernet, nic, true, device);
        Assert.AreEqual("Likely tunnelled", path.Decide(false, true));
        foreach (var kind in new[] {
            Program.InterfaceKind(NetworkInterfaceType.Wwanpp, "5G", false, null),
            Program.InterfaceKind(NetworkInterfaceType.Wwanpp2, "Mobile", false, null),
            Program.InterfaceKind(NetworkInterfaceType.Ethernet, nic, false, device),
            Program.InterfaceKind(NetworkInterfaceType.Ethernet, "VMware VMXNET3", false, @"PCI\VEN_15AD&DEV_07B0") })
        {
            path.Route = kind;
            Assert.AreEqual("Appears direct", path.Decide(false, true));
            Assert.AreEqual("Unknown", path.Decide(true, true));
        }
    }

    [TestMethod]
    public void GatewayChecksAreHostSpecificAndCannotClassifyUdp()
    {
        var dns = new GatewayDns("gateway", null, ["40.64.144.1"]);
        var tls = new GatewayTls("GATEWAY", "40.64.144.1", "issuer", "Expected chain");
        var path = Gateway();
        path.AttachGatewayChecks(dns, tls);
        Assert.AreEqual("Appears direct", path.Decide(false, true));
        path.AttachGatewayChecks(dns with { Indicator = "SWG" }, tls);
        Assert.AreEqual("Unknown", path.Decide(false, true));
        path.AttachGatewayChecks(dns, tls with { Assessment = "Certificate needs review" });
        Assert.AreEqual("Unknown", path.Decide(false, true));
        path.Turn = new("203.0.113.4", null, "Direct");
        Assert.AreEqual("Appears direct", path.Decide(true, true));
        path = Gateway();
        path.AttachGatewayChecks(dns, tls with { Host = "rdweb.wvd.microsoft.com" });
        Assert.IsNull(path.TlsCheck);
        Assert.AreEqual("Unknown", path.Decide(false, true));
    }

    [TestMethod]
    public void CoverageOrCloudOwnershipCannotProveBypass()
    {
        var path = Gateway();
        Program.SetIpCoverage(path, false, true);
        Assert.AreEqual("Appears direct", path.Decide(false, true));
        foreach (bool ipv4 in new[] { true, false })
        {
            path = Gateway();
            Program.SetIpCoverage(path, true, ipv4);
            Assert.AreEqual("Unknown", path.Decide(false, true));
            StringAssert.Contains(path.Describe(), "IPv6");
        }
        path = Gateway();
        foreach (var org in new[] { "AS8075 Microsoft", "AS16509 Amazon" })
        {
            var classification = Program.ClassifySource(IPAddress.Parse("20.0.0.1"), org, null, null);
            path.Https = path.Turn = new("20.0.0.1", org, classification);
            Assert.AreEqual("Unknown", path.Decide(true, true));
        }
    }

    [TestMethod]
    public void ProxyOutcomesDoNotConfuseAuthenticationAndAcceptance()
    {
        var path = Gateway();
        path.AutoProxy = "http://proxy:8080";
        Assert.AreEqual("Unknown", path.Decide(false, true));
        path.Proxy = path.AutoProxy;
        path.ConnectOutcome = Program.ConnectStatus("HTTP/1.1 407 Proxy Authentication Required");
        StringAssert.Contains(path.ConnectOutcome, "407");
        Assert.AreEqual("Unknown", path.Decide(false, true));
        path.ConnectOutcome = Program.ConnectStatus("HTTP/1.1 403 Forbidden");
        StringAssert.Contains(path.ConnectOutcome, "403");
        Assert.AreEqual("Unknown", path.Decide(false, true));
        Assert.AreNotEqual("Accepted", Program.ConnectStatus("HTTP/1.1 2000"));
        path.ConnectOutcome = Program.ConnectStatus("HTTP/1.1 200 Connection established");
        path.ConnectAccepted = path.ConnectOutcome == "Accepted";
        Assert.AreEqual("Confirmed proxy", path.Decide(false, true));
    }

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
        Assert.AreEqual("Unknown", path.Decide(false, true));
        path.Endpoint = "40.64.145.10";
        path.RttMs = 12;
        Assert.AreEqual("Appears direct", path.Decide(false, true));
        path.Components.AddRange(["GlobalProtect", "Zscaler Tunnel"]);
        Assert.AreEqual("Appears direct", path.Decide(false, true));
        path.Incomplete = true;
        Assert.AreEqual("Unknown", path.Decide(false, true));
        Assert.AreEqual("Unknown", path.Decide(true, true));
        path.Route = "Unknown";
        Assert.AreEqual("Unknown", path.Decide(true, false));
        path.Proxy = "http://localhost:1234";
        Assert.AreEqual("Unknown", path.Decide(false, true), "The scanner and Windows disagree.");
        path.SystemProxy = path.WinHttp = path.Proxy;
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
        var path = new PathEvidence { Route = "Physical", Host = "relay", Endpoint = "51.5.0.1", RttMs = 14 };
        path.Turn = path.Https = new(ip.ToString(), null, "Unknown");
        Assert.AreEqual("Unknown", path.Decide(true, true));
        path.Turn = new(ip.ToString(), null, Program.ClassifySource(ip, null, range, null));
        Assert.AreEqual("Appears direct", path.Decide(true, true));
        Assert.AreEqual("Unknown", path.Decide(true, false));
        path.Route = "Mixed";
        Assert.AreEqual("Mixed routes", path.Decide(true, true));
    }

    [TestMethod]
    public void MatchingIspSupportsTurnButNotApplicationBypass()
    {
        var ip = IPAddress.Parse("82.5.17.16");
        var path = new PathEvidence { Route = "Physical", Host = "relay", Endpoint = "51.5.1.1", RttMs = 10 };
        path.Components.AddRange(["GSA", "WireGuard"]);
        path.Turn = path.Https = new(ip.ToString(), "AS5089 Virgin Media", Program.ClassifySource(ip, "AS5089 Virgin Media", null, null));
        Assert.AreEqual("Appears direct", path.Decide(true, true));
        Assert.AreEqual("Unknown", path.Decide(false, true));
        path.Https = new("20.1.2.3", "Microsoft", "Unknown");
        Assert.AreEqual("Unknown", path.Decide(true, true));
        path.Https = new("20.1.2.4", "AS22616", Program.ClassifySource(ip, "AS22616", null, null));
        Assert.AreEqual("Appears direct", path.Decide(true, true));
        path.Turn = path.Https;
        Assert.AreEqual("Likely tunnelled", path.Decide(true, true));
        path.Route = "VPN";
        path.Turn = new(ip.ToString(), "Example", "Direct");
        Assert.AreEqual("Conflicting evidence", path.Decide(true, true));
        Assert.AreEqual("Unknown", path.Decide(true, false));
        path.Turn = null;
        path.Endpoint = null;
        Assert.AreEqual("VPN route selected", path.Decide(true, true));
    }

    [TestMethod]
    public void LiveGatewayDisagreementIsNotOverriddenByTheScanner()
    {
        var path = new PathEvidence { Route = "VPN", Host = "gateway" };
        path.Live.Add(new("msrdc", 1, "local", "remote", "Wi-Fi", false));
        Assert.AreEqual("Conflicting evidence", path.Decide(false, true));
        path.Route = "Physical";
        path.Proxy = "http://localhost:9000";
        path.ConnectAccepted = true;
        Assert.AreEqual("Conflicting evidence", path.Decide(false, true));
        path.Live.Add(new("msrdc", 2, "local", "remote", "PANGP", true));
        Assert.AreEqual("Conflicting evidence", path.Decide(false, true));
    }

    [TestMethod]
    public void ClientProxyCandidatesExcludeUnrelatedConnections()
    {
        Assert.IsNull(Program.ClassifyClientPeer(IPAddress.Loopback, 5050, false, null));
        Assert.IsNull(Program.ClassifyClientPeer(IPAddress.Parse("10.1.2.3"), 443, false, null));
        Assert.AreEqual("Local agent", Program.ClassifyClientPeer(IPAddress.Loopback, 9000, false, "ZSATunnel"));
        Assert.AreEqual("Configured proxy", Program.ClassifyClientPeer(IPAddress.Parse("10.1.2.3"), 8080, true, null));
        Assert.AreEqual("Gateway", Program.ClassifyClientPeer(IPAddress.Parse("40.64.145.1"), 443, false, null));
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
