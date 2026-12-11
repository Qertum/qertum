using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Qertum.Services;
using Qertum.Services.Approvals;
using Qertum.Services.Auth;
using Qertum.Services.Deployment.Probe;
using Qertum.Services.Lifecycle;
using Qertum.Tests.BulkOperations;
using Qertum.Tests.Issuers;

namespace Qertum.Tests.Deployment;

public sealed class ProbeSettingsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Route = "/v1/settings/probe";

    private static object Body(bool enabled, string[] networks, string[]? names = null, int[]? ports = null) =>
        new { enabled, allowedNetworks = networks, allowedNames = names ?? [], ports = ports ?? [443] };

    private static (IssuerApiHost Host, RecordingAudit Audit, RecordingWebhooks Webhooks) Host()
    {
        var audit = new RecordingAudit();
        var webhooks = new RecordingWebhooks();
        var host = new IssuerApiHost(services =>
        {
            services.RemoveAll<IAuditLogService>();
            services.AddSingleton<IAuditLogService>(audit);
            services.RemoveAll<INotificationPublisher>();
            services.AddSingleton<INotificationPublisher>(webhooks);
        });
        return (host, audit, webhooks);
    }

    [Fact]
    public async Task Put_AsAdmin_StoresAndAudits_AndTheWebhookCarriesOnlyCounts()
    {
        var (host, audit, webhooks) = Host();
        await using var _ = host;

        var response = await host.Sub("sub-alice").PutAsJsonAsync(Route, Body(true, ["10.0.0.0/8"], [".corp.example"], [443, 8443]), Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
        Assert.True(json.GetProperty("enabled").GetBoolean());
        Assert.Equal("10.0.0.0/8", json.GetProperty("allowedNetworks")[0].GetString());
        var entry = Assert.Single(audit.Entries, e => e.Action == WellKnownWebhookEvents.ProbeSettingsChanged);
        Assert.Contains("probing: off -> on", entry.Detail);
        Assert.Contains("networks: (none) -> 10.0.0.0/8", entry.Detail);
        Assert.Contains("ports: 443 -> 443, 8443", entry.Detail);
        var evt = Assert.Single(webhooks.Events, e => e.EventType == WellKnownWebhookEvents.ProbeSettingsChanged);
        Assert.Equal(["enabled", "nameCount", "networkCount", "portCount"], evt.Fields!.Keys.Order(StringComparer.Ordinal));
        Assert.Equal("1", evt.Fields["networkCount"]);
        Assert.DoesNotContain(evt.Fields.Values, v => v!.Contains("10.0.0.0", StringComparison.Ordinal));

        await using (var db = host.Kit.Database.CreateContext())
        {
            var stored = ProbeSettings.Read(await db.Settings.SingleAsync(Ct));
            Assert.True(stored.Enabled);
            Assert.Equal([443, 8443], stored.Ports);
            Assert.Equal(["corp.example"], stored.NameSuffixes);
        }

        var before = audit.Entries.Count;
        await host.Sub("sub-alice").PutAsJsonAsync(Route, Body(true, ["10.0.0.0/8"], [".corp.example"], [443, 8443]), Ct);
        Assert.Equal(before, audit.Entries.Count);
    }

    [Theory]
    [InlineData("""{"enabled":true,"allowedNetworks":["10.0.0.0/33"],"allowedNames":[],"ports":[443]}""")]
    [InlineData("""{"enabled":true,"allowedNetworks":[],"allowedNames":["bad name"],"ports":[443]}""")]
    [InlineData("""{"enabled":true,"allowedNetworks":[],"allowedNames":[],"ports":[0]}""")]
    [InlineData("""{"enabled":true,"allowedNetworks":[],"allowedNames":[],"ports":[443,443]}""")]
    [InlineData("""{"enabled":true,"allowedNetworks":[],"allowedNames":[],"ports":[1,2,3,4,5,6,7,8,9,10,11]}""")]
    [InlineData("""{"allowedNetworks":[],"allowedNames":[],"ports":[443]}""")]
    public async Task Put_InvalidBody_Is400(string body)
    {
        var (host, _, _) = Host();
        await using var _host = host;
        using var content = new StringContent(body, System.Text.Encoding.UTF8, "application/json");
        Assert.Equal(HttpStatusCode.BadRequest, (await host.Sub("sub-alice").PutAsync(Route, content, Ct)).StatusCode);
    }

    [Fact]
    public async Task Put_TooManyNetworks_Is400()
    {
        var (host, _, _) = Host();
        await using var _host = host;
        var networks = Enumerable.Range(0, 51).Select(i => $"10.0.{i}.0/24").ToArray();
        Assert.Equal(HttpStatusCode.BadRequest, (await host.Sub("sub-alice").PutAsJsonAsync(Route, Body(true, networks), Ct)).StatusCode);
    }

    [Fact]
    public async Task Put_NonAdmin_Is403_AndGetNeedsSettingsEdit()
    {
        var (host, _, _) = Host();
        await using var _host = host;
        // Granted before the first call: grants are cached per role.
        await host.GrantAsync("operator", AppPermissions.SettingsEdit);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.Sub("sub-bob", "operator").PutAsJsonAsync(Route, Body(true, []), Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.Sub("sub-carol", "nobody").GetAsync(Route, Ct)).StatusCode);
        var read = await (await host.Sub("sub-bob", "operator").GetAsync(Route, Ct)).Content.ReadFromJsonAsync<JsonElement>(Ct);
        Assert.False(read.GetProperty("enabled").GetBoolean());
        Assert.Equal(443, read.GetProperty("ports")[0].GetInt32());
    }

    [Fact]
    public void Put_IsOnTheStepUpTable_NotTheApprovalTable()
    {
        Assert.True(StepUpRoutes.IsProtected("PUT", Route));
        Assert.Null(ApprovalRoutes.Find("PUT", Route));
    }

    [Fact]
    public async Task GeneralSave_KeepsProbeSettings()
    {
        var (host, _, _) = Host();
        await using var _host = host;
        var admin = host.Sub("sub-alice");
        await admin.PutAsJsonAsync(Route, Body(true, ["10.0.0.0/8"]), Ct);
        var settings = await (await admin.GetAsync("/v1/settings", Ct)).Content.ReadFromJsonAsync<JsonElement>(Ct);
        var body = JsonSerializer.Deserialize<Dictionary<string, object?>>(settings.GetRawText())!;
        body["probeEnabled"] = false;
        body["probeAllowedNetworksJson"] = "[\"0.0.0.0/0\"]";
        body["probePortsJson"] = "[22]";
        Assert.Equal(HttpStatusCode.OK, (await admin.PutAsJsonAsync("/v1/settings", body, Ct)).StatusCode);

        await using var db = host.Kit.Database.CreateContext();
        var stored = ProbeSettings.Read(await db.Settings.SingleAsync(Ct));
        Assert.True(stored.Enabled);
        Assert.Equal([443], stored.Ports);
        Assert.Equal("10.0.0.0/8", stored.Networks.Single().ToString());
    }

    [Fact]
    public void Read_DefaultSettings_AreOffEmptyAnd443()
    {
        var read = ProbeSettings.Read(new CaSettings { ProbePortsJson = null });
        Assert.False(read.Enabled);
        Assert.Empty(read.Networks);
        Assert.Empty(read.NameSuffixes);
        Assert.Equal([443], read.Ports);
    }

    [Theory]
    [InlineData("www.corp.example", ".corp.example", true)]
    [InlineData("corp.example", ".corp.example", true)]
    [InlineData("WWW.CORP.EXAMPLE.", "corp.example", true)]
    [InlineData("evilcorp.example", ".corp.example", false)]
    [InlineData("www.other.example", ".corp.example", false)]
    [InlineData("anything.example", null, true)]
    public void NameAllowed_Cases(string name, string? suffix, bool expected) =>
        Assert.Equal(expected, ProbeSettings.NameAllowed(name, suffix is null ? [] : [suffix]));
}
