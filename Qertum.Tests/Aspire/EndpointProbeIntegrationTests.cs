using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Qertum.Services;
using Qertum.Tests.Deployment;
using CertificateRequest = Qertum.Services.CertificateRequest;

namespace Qertum.Tests.Aspire;

/// <summary>
/// The endpoint probe end to end: the real queue consumer probes TLS endpoints this test process serves on loopback.
/// A renewal's endpoint serves the renewal (Current), its predecessor (Stale), a foreign certificate (Other), and a
/// closed port (Unreachable); with loopback taken off the network list every target becomes NotAllowed.
/// </summary>
[Collection("AspireIntegration")]
public sealed class EndpointProbeIntegrationTests(AspireIntegrationFixture fixture)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(120);
    private static readonly TimeSpan PollEvery = TimeSpan.FromSeconds(2);

    private HttpClient Api => fixture.ApiClientAsAdmin;

    private async Task<CertificateRequest> GetAsync(Guid id) =>
        (await Api.GetFromJsonAsync<CertificateRequest>($"/v1/certificate-requests/{id}", Ct))!;

    private async Task<CertificateRequest> IssueAsync(Func<Task<HttpResponseMessage>> create)
    {
        var response = await create();
        response.EnsureSuccessStatusCode();
        var request = (await response.Content.ReadFromJsonAsync<CertificateRequest>(Ct))!;
        (await Api.PostAsync($"/v1/certificate-requests/{request.Id}/approve", null, Ct)).EnsureSuccessStatusCode();
        return await TestHelpers.PollUntilAsync(() => GetAsync((Guid)request.Id), r => r.Status == CertificateRequestStatus.Issued, Patience, PollEvery);
    }

    private async Task<X509Certificate2> PfxAsync(Guid id)
    {
        var response = await Api.PostAsJsonAsync($"/v1/certificate-requests/{id}/pfx", new { password = "probe-test", includeChain = false }, Ct);
        response.EnsureSuccessStatusCode();
        return X509CertificateLoader.LoadPkcs12(await response.Content.ReadAsByteArrayAsync(Ct), "probe-test");
    }

    private async Task<JsonElement> ReportAsync(Guid id) =>
        await Api.GetFromJsonAsync<JsonElement>($"/v1/certificate-requests/{id}/probes", Ct);

    private Task SettingsAsync(bool enabled, string network, params int[] ports) =>
        Api.PutAsJsonAsync("/v1/settings/probe", new { enabled, allowedNetworks = new[] { network }, allowedNames = Array.Empty<string>(), ports }, Ct)
            .ContinueWith(t => t.Result.EnsureSuccessStatusCode(), Ct);

    // The certificate also names its CN (a DNS SAN that does not resolve); the loopback endpoints are the IP SAN's.
    private static Dictionary<int, string> States(JsonElement report) =>
        report.GetProperty("targets").EnumerateArray().Where(t => t.GetProperty("name").GetString() == "127.0.0.1")
            .ToDictionary(t => t.GetProperty("port").GetInt32(), t => t.GetProperty("state").GetString()!);

    /// <summary>Probes until a run later than <paramref name="after"/> has refused every loopback target; returns its time.</summary>
    private async Task<DateTime> RefusedAfterAsync(Guid id, DateTime after)
    {
        var report = await TestHelpers.PollUntilAsync(async () =>
        {
            await Api.PostAsync($"/v1/certificate-requests/{id}/probe", null, Ct);
            return await ReportAsync(id);
        }, r => States(r) is { Count: 4 } states && states.Values.All(s => s == "NotAllowed") && Checked(r) > after, Patience, PollEvery);
        return Checked(report);

        static DateTime Checked(JsonElement report) => report.GetProperty("targets").EnumerateArray()
            .Where(t => t.GetProperty("name").GetString() == "127.0.0.1").Min(t => t.GetProperty("lastCheckedUtc").GetDateTime());
    }

    [Fact(DisplayName = "IT-PROBE-001")]
    public async Task ProbeAgainstLocalEndpoints_ReportsCurrentStaleOtherUnreachable_AndARefusal()
    {
        var original = await IssueAsync(() => Api.PostAsJsonAsync("/v1/certificate-requests", new
        {
            CommonName = TestHelpers.UniqueCN(), Type = "WebServer", PropertiesJson = """{"ipAddresses":["127.0.0.1"]}"""
        }, Ct));
        await Task.Delay(TimeSpan.FromSeconds(1.5), Ct); // the renewal must start at a later second
        var renewal = await IssueAsync(() => Api.PostAsync($"/v1/certificate-requests/{original.Id}/renew", null, Ct));

        using var oldLeaf = await PfxAsync((Guid)original.Id);
        using var newLeaf = await PfxAsync((Guid)renewal.Id);
        var (_, foreignIntermediate, foreignLeaf) = TestTlsEndpoint.Chain("other.probe.local");
        await using var current = TestTlsEndpoint.Serving(newLeaf);
        await using var stale = TestTlsEndpoint.Serving(oldLeaf);
        await using var other = TestTlsEndpoint.Serving(foreignLeaf, [foreignIntermediate]);
        var closed = TestTlsEndpoint.ClosedPort();
        var renewalId = (Guid)renewal.Id;

        try
        {
            await SettingsAsync(true, "127.0.0.0/8", current.Port, stale.Port, other.Port, closed);
            Assert.Equal(System.Net.HttpStatusCode.Accepted, (await Api.PostAsync($"/v1/certificate-requests/{renewalId}/probe", null, Ct)).StatusCode);

            var report = await TestHelpers.PollUntilAsync(() => ReportAsync(renewalId),
                r => States(r).Count == 4, Patience, PollEvery);
            var states = States(report);
            Assert.Equal("Current", states[current.Port]);
            Assert.Equal("Stale", states[stale.Port]);
            Assert.Equal("Other", states[other.Port]);
            Assert.Equal("Unreachable", states[closed]);

            // Loopback off the list. The scheduled probe also checks other tests' certificates for 127.0.0.1, and one of
            // those runs may have started before the change: count from the first refused report on.
            await SettingsAsync(true, "10.0.0.0/8", current.Port, stale.Port, other.Port, closed);
            var refused = await RefusedAfterAsync(renewalId, DateTime.MinValue);
            var acceptsBefore = current.Accepts + stale.Accepts + other.Accepts;
            await RefusedAfterAsync(renewalId, refused);
            Assert.Equal(acceptsBefore, current.Accepts + stale.Accepts + other.Accepts);
        }
        finally
        {
            await SettingsAsync(false, "127.0.0.0/8", 443);
        }
    }
}
