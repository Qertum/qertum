using System.Diagnostics;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using Qertum.Services;
using Qertum.Services.Deployment.Probe;

namespace Qertum.Tests.Deployment;

public sealed class TlsProberTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly TlsProber Prober = new(TimeProvider.System);

    [Fact]
    public async Task ServesCurrentCertificate_CapturesLeafAndChain()
    {
        var (_, intermediate, leaf) = TestTlsEndpoint.Chain("probe.test.local");
        await using var endpoint = TestTlsEndpoint.Serving(leaf, [intermediate]);

        var attempt = await Prober.ProbeAsync(IPAddress.Loopback, endpoint.Port, "probe.test.local", TimeSpan.FromSeconds(5), Ct);

        Assert.Null(attempt.Failure);
        Assert.Equal(CertificateMatchData.Sha256Hex(leaf.RawData), attempt.Served!.LeafSha256);
        Assert.Equal([CertificateMatchData.Sha256Hex(intermediate.RawData)], attempt.Served.ChainSha256);
    }

    [Fact]
    public async Task ClosedPort_IsRefused()
    {
        var attempt = await Prober.ProbeAsync(IPAddress.Loopback, TestTlsEndpoint.ClosedPort(), "x.test.local", TimeSpan.FromSeconds(5), Ct);
        Assert.Null(attempt.Served);
        Assert.Equal(ProbeUnreachableReason.Refused, attempt.Failure);
    }

    [Fact]
    public async Task SilentEndpoint_IsUnreachableTimeout_WithinTheTimeout()
    {
        await using var endpoint = TestTlsEndpoint.Silent();
        var watch = Stopwatch.StartNew();

        var attempt = await Prober.ProbeAsync(IPAddress.Loopback, endpoint.Port, "silent.test.local", TimeSpan.FromSeconds(1), Ct);

        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(3), $"took {watch.Elapsed}");
        Assert.Equal(ProbeUnreachableReason.Timeout, attempt.Failure);
        Assert.Equal(1, endpoint.Accepts);
    }

    [Fact]
    public async Task SniIsTheName_AndAnIpTargetSendsNone()
    {
        var (_, intermediate, leaf) = TestTlsEndpoint.Chain("sni.test.local");
        await using var endpoint = TestTlsEndpoint.Serving(leaf, [intermediate]);

        await Prober.ProbeAsync(IPAddress.Loopback, endpoint.Port, "sni.test.local", TimeSpan.FromSeconds(5), Ct);
        await Prober.ProbeAsync(IPAddress.Loopback, endpoint.Port, null, TimeSpan.FromSeconds(5), Ct);

        Assert.Equal(["sni.test.local", ""], endpoint.SniSeen);
    }

    [Fact]
    public async Task Probe_ConnectsToTheEvaluatedAddress_NotTheName()
    {
        // The name does not resolve anywhere; the probe still reaches the address it was given, so no lookup happened.
        var (_, intermediate, leaf) = TestTlsEndpoint.Chain("never-resolves.invalid");
        await using var endpoint = TestTlsEndpoint.Serving(leaf, [intermediate]);

        var attempt = await Prober.ProbeAsync(IPAddress.Loopback, endpoint.Port, "never-resolves.invalid", TimeSpan.FromSeconds(5), Ct);

        Assert.NotNull(attempt.Served);
        Assert.Equal([IPAddress.Loopback], endpoint.LocalAddressesSeen);
    }
}
