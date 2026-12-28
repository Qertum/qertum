using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Qertum.Services;
using Qertum.Services.Deployment.Probe;
using Qertum.Tests.BulkOperations;
using Qertum.Tests.Issuers;

namespace Qertum.Tests.Deployment;

public sealed class ProbeEndpointsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static string Base(CertificateRequestId id) => $"/v1/certificate-requests/{id}";

    private static (IssuerApiHost Host, RecordingAudit Audit) Host()
    {
        var audit = new RecordingAudit();
        return (new IssuerApiHost(services =>
        {
            services.RemoveAll<IAuditLogService>();
            services.AddSingleton<IAuditLogService>(audit);
        }), audit);
    }

    private static async Task<CertificateRequestId> SeedAsync(IssuerApiHost host, string? pem = null, bool probing = true, string owner = "sub-owner")
    {
        using var scope = host.Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
        var settings = await db.Settings.SingleAsync(Ct);
        settings.ProbeEnabled = probing;
        pem ??= ProbeEligibilityTests.Pem("www.probe.local", b =>
        {
            b.AddDnsName("www.probe.local");
            b.AddDnsName("*.apps.probe.local");
        });
        var request = new CertificateRequest
        {
            CommonName = $"{Guid.NewGuid():N}.local", RequestedBy = "owner", RequestedBySubject = owner, Type = "WebServer",
            Status = CertificateRequestStatus.Issued, CertificatePem = pem,
            ValidFrom = DateTime.UtcNow.AddDays(-1), ValidTo = DateTime.UtcNow.AddDays(30)
        };
        db.CertificateRequests.Add(request);
        var target = new ProbeTarget
        {
            CertificateRequestId = request.Id, Name = "www.probe.local", Address = "10.0.0.5", Port = 443,
            State = ProbeState.Stale, ServedFingerprint = "ab", ChainMatches = true, ServedByQertum = true,
            StateSinceUtc = new DateTime(2026, 12, 2, 0, 0, 0, DateTimeKind.Utc), LastCheckedUtc = new DateTime(2026, 12, 3, 0, 0, 0, DateTimeKind.Utc)
        };
        db.ProbeTargets.Add(target);
        for (var i = 0; i < 101; i++)
            db.ProbeStateChanges.Add(new ProbeStateChange
            {
                ProbeTargetId = target.Id, FromState = ProbeState.Current, ToState = ProbeState.Stale,
                AtUtc = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddHours(i)
            });
        await db.SaveChangesAsync(Ct);
        return request.Id;
    }

    [Fact]
    public async Task Report_ViewerReadsTargets_AndNotProbeableNames()
    {
        var (host, _) = Host();
        await using var _h = host;
        var id = await SeedAsync(host);
        await host.GrantAsync("viewer", AppPermissions.CertificatesView);

        var report = await (await host.Role("viewer").GetAsync($"{Base(id)}/probes", Ct)).Content.ReadFromJsonAsync<JsonElement>(Ct);

        Assert.True(report.GetProperty("probeable").GetBoolean());
        Assert.True(report.GetProperty("probingEnabled").GetBoolean());
        Assert.False(report.GetProperty("excluded").GetBoolean());
        var note = Assert.Single(report.GetProperty("notProbeableNames").EnumerateArray());
        Assert.Equal("*.apps.probe.local", note.GetProperty("name").GetString());
        Assert.Equal("a wildcard name", note.GetProperty("reason").GetString());
        var target = Assert.Single(report.GetProperty("targets").EnumerateArray());
        Assert.Equal(("www.probe.local", "10.0.0.5", 443, "Stale"),
            (target.GetProperty("name").GetString(), target.GetProperty("address").GetString(), target.GetProperty("port").GetInt32(), target.GetProperty("state").GetString()));
    }

    [Fact]
    public async Task Report_HasNoKeyOrPemFields()
    {
        var (host, _) = Host();
        await using var _h = host;
        var id = await SeedAsync(host);
        var report = await (await host.Admin().GetAsync($"{Base(id)}/probes", Ct)).Content.ReadFromJsonAsync<JsonElement>(Ct);
        Assert.Equal(["excluded", "notProbeableNames", "notProbeableReason", "probeable", "probingEnabled", "stillServedAfterEnd", "targets"],
            report.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.Equal(["address", "chainMatches", "lastCheckedUtc", "name", "port", "servedByQertum", "servedFingerprint", "state", "stateSinceUtc", "unreachableReason"],
            report.GetProperty("targets")[0].EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.Equal(HttpStatusCode.NotFound, (await host.Admin().GetAsync($"/v1/certificate-requests/{Guid.NewGuid()}/probes", Ct)).StatusCode);
    }

    [Fact]
    public async Task Report_ForAClientCertificate_SaysWhyNot()
    {
        var (host, _) = Host();
        await using var _h = host;
        var id = await SeedAsync(host, ProbeEligibilityTests.Pem("client", b => b.AddDnsName("client.local"), "1.3.6.1.5.5.7.3.2"));
        var report = await (await host.Admin().GetAsync($"{Base(id)}/probes", Ct)).Content.ReadFromJsonAsync<JsonElement>(Ct);
        Assert.False(report.GetProperty("probeable").GetBoolean());
        Assert.Equal("not a TLS server certificate", report.GetProperty("notProbeableReason").GetString());
    }

    [Fact]
    public async Task Exclusion_OwnerOrManage_Changes_AndAudits()
    {
        var (host, audit) = Host();
        await using var _h = host;
        var id = await SeedAsync(host);
        await host.GrantAsync("viewer", AppPermissions.CertificatesView);
        await host.GrantAsync("manager", AppPermissions.CertificatesView, AppPermissions.CertificatesManage);

        Assert.Equal(HttpStatusCode.BadRequest, (await host.Sub("sub-owner", "viewer").PutAsJsonAsync($"{Base(id)}/probe-exclusion", new { }, Ct)).StatusCode);
        var response = await host.Sub("sub-owner", "viewer").PutAsJsonAsync($"{Base(id)}/probe-exclusion", new { excluded = true }, Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True((await response.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("excluded").GetBoolean());
        var entry = Assert.Single(audit.Entries, e => e.Action == "ProbeExclusionChanged");
        Assert.Equal("never probe: off -> on", entry.Detail);

        await host.Sub("sub-owner", "viewer").PutAsJsonAsync($"{Base(id)}/probe-exclusion", new { excluded = true }, Ct);
        Assert.Single(audit.Entries, e => e.Action == "ProbeExclusionChanged");

        Assert.Equal(HttpStatusCode.OK, (await host.Sub("sub-mallory", "manager").PutAsJsonAsync($"{Base(id)}/probe-exclusion", new { excluded = false }, Ct)).StatusCode);
        await using var db = host.Kit.Database.CreateContext();
        Assert.False(await db.CertificateRequests.Where(r => r.Id == id).Select(r => r.ProbeExcluded).SingleAsync(Ct));
    }

    [Fact]
    public async Task Exclusion_OtherViewer_Is403()
    {
        var (host, _) = Host();
        await using var _h = host;
        var id = await SeedAsync(host);
        await host.GrantAsync("viewer", AppPermissions.CertificatesView);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await host.Sub("sub-other", "viewer").PutAsJsonAsync($"{Base(id)}/probe-exclusion", new { excluded = true }, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await host.Sub("sub-other", "viewer").PostAsync($"{Base(id)}/probe", null, Ct)).StatusCode);
    }

    [Fact]
    public async Task ProbeNow_WhenOff_Is409()
    {
        var (host, _) = Host();
        await using var _h = host;
        var id = await SeedAsync(host, probing: false);
        var response = await host.Admin().PostAsync($"{Base(id)}/probe", null, Ct);
        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Contains("Probing is switched off.", await response.Content.ReadAsStringAsync(Ct));
    }

    [Fact]
    public async Task ProbeNow_NotProbeable_Is422WithReason()
    {
        var (host, _) = Host();
        await using var _h = host;
        var id = await SeedAsync(host, ProbeEligibilityTests.Pem("ca", b => b.AddDnsName("ca.local"), null, ca: true));
        var response = await host.Admin().PostAsync($"{Base(id)}/probe", null, Ct);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
        Assert.Contains("a CA certificate", await response.Content.ReadAsStringAsync(Ct));
    }

    [Fact]
    public async Task ProbeNow_TwiceQueuesOnce_AuditsOnce()
    {
        var (host, audit) = Host();
        await using var _h = host;
        var id = await SeedAsync(host);

        Assert.Equal(HttpStatusCode.Accepted, (await host.Sub("sub-owner", "admin").PostAsync($"{Base(id)}/probe", null, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, (await host.Sub("sub-owner", "admin").PostAsync($"{Base(id)}/probe", null, Ct)).StatusCode);

        await using var db = host.Kit.Database.CreateContext();
        var job = await db.BackgroundJobs.SingleAsync(j => j.JobType == WellKnownJobTypes.EndpointProbe, Ct);
        Assert.Equal($"endpoint-probe:{id.Value}", job.ConcurrencyKey);
        Assert.Single(audit.Entries, e => e.Action == "ProbeRequested");
    }

    [Fact]
    public async Task History_NewestFirst_Paged()
    {
        var (host, _) = Host();
        await using var _h = host;
        var id = await SeedAsync(host);

        var first = await (await host.Admin().GetAsync($"{Base(id)}/probes/history", Ct)).Content.ReadFromJsonAsync<JsonElement>(Ct);
        var second = await (await host.Admin().GetAsync($"{Base(id)}/probes/history?page=2", Ct)).Content.ReadFromJsonAsync<JsonElement>(Ct);

        Assert.Equal(101, first.GetProperty("totalCount").GetInt32());
        Assert.Equal(100, first.GetProperty("items").GetArrayLength());
        Assert.Equal(new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddHours(100), first.GetProperty("items")[0].GetProperty("atUtc").GetDateTime());
        Assert.Equal("www.probe.local", first.GetProperty("items")[0].GetProperty("name").GetString());
        Assert.Equal(1, second.GetProperty("items").GetArrayLength());
    }
}
