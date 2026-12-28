using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Qertum.Services;
using Qertum.Services.Deployment;
using Qertum.Services.Deployment.Probe;
using Qertum.Tests.BulkOperations;
using Qertum.Tests.Issuers;

namespace Qertum.Tests.Deployment;

/// <summary><c>POST /v1/deployment-reports</c>: any certificate by fingerprint, with an answer about that certificate only.</summary>
public sealed class DeploymentReportEndpointTests
{
    private const string Foreign = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private readonly RecordingAudit _audit = new();

    private async Task<IssuerApiHost> HostAsync()
    {
        var host = new IssuerApiHost(services =>
        {
            services.RemoveAll<IAuditLogService>();
            services.AddSingleton<IAuditLogService>(_audit);
        });
        await host.GrantAsync("agent", AppPermissions.DeploymentsReport);
        return host;
    }

    private static async Task<CertificateRequest> SeedAsync(IssuerApiHost host, int startedDaysAgo, Action<CertificateRequest>? change = null,
        CertificateRequestId? renewedFrom = null, params string[] names)
    {
        if (names.Length == 0) names = ["www.report.local"];
        var request = new CertificateRequest
        {
            CommonName = names[0], RequestedBy = "someone-else", RequestedBySubject = "sub-someone-else", Type = "WebServer",
            Status = CertificateRequestStatus.Issued, KeyAlgorithm = CertificateKeyAlgorithm.Rsa, RenewedFromId = renewedFrom,
            CertificatePem = ProbeEligibilityTests.Pem(names[0], b => { foreach (var name in names) b.AddDnsName(name); }),
            ValidFrom = DateTime.UtcNow.AddDays(-startedDaysAgo), ValidTo = DateTime.UtcNow.AddDays(30)
        };
        change?.Invoke(request);
        await using var db = host.Kit.Database.CreateContext();
        db.CertificateRequests.Add(request);
        CertificateMatchData.Fill(request, db);
        await db.SaveChangesAsync(Ct);
        return request;
    }

    private static object Body(string fingerprint, string name = "www.report.local", int? port = 443, DateTime? seenAtUtc = null) =>
        new { fingerprint, certificateNames = new[] { "foreign.example" }, name, address = "192.0.2.10", port, seenAtUtc };

    private static async Task<string> StateAsync(HttpClient client, object body)
    {
        using var response = await client.PostAsJsonAsync("/v1/deployment-reports", body, Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var answer = await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
        // The answer must never grow a field about another certificate.
        Assert.Equal(["state"], answer.EnumerateObject().Select(p => p.Name));
        return answer.GetProperty("state").GetString()!;
    }

    private static async Task<List<DeploymentReport>> RowsAsync(IssuerApiHost host)
    {
        await using var db = host.Kit.Database.CreateContext();
        return await db.DeploymentReports.AsNoTracking().OrderBy(r => r.Port).ToListAsync(Ct);
    }

    [Fact]
    public async Task AnyCertificate_CanBeReported_WithoutOwningIt_AndCountsAsReportedEvidence()
    {
        await using var host = await HostAsync();
        var request = await SeedAsync(host, 10);

        Assert.Equal("Current", await StateAsync(host.Sub("agent-1", "agent"), Body(request.LeafSha256!)));

        var row = Assert.Single(await RowsAsync(host));
        Assert.Equal(("agent-1", 443, request.Id, ""), (row.ReporterSubject, row.Port, row.CertificateRequestId, row.CertificateNames));
        await using var db = host.Kit.Database.CreateContext();
        Assert.Equal(DeploymentObservationSource.Acknowledgement, (await db.DeploymentObservations.SingleAsync(Ct)).Source);
        var entry = Assert.Single(_audit.Entries, e => e.Action == "DeploymentReported");
        Assert.DoesNotContain("192.0.2.10", entry.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WithoutThePermission_ItIsForbidden_AndAnonymous401()
    {
        await using var host = await HostAsync();
        await host.GrantAsync("viewer", AppPermissions.CertificatesView, AppPermissions.CertificatesManage);

        using var viewer = await host.Role("viewer").PostAsJsonAsync("/v1/deployment-reports", Body(Foreign), Ct);
        using var anonymous = await host.Anonymous().PostAsJsonAsync("/v1/deployment-reports", Body(Foreign), Ct);

        Assert.Equal((HttpStatusCode.Forbidden, HttpStatusCode.Unauthorized), (viewer.StatusCode, anonymous.StatusCode));
        Assert.Empty(await RowsAsync(host));
    }

    [Fact]
    public async Task AForeignCertificate_IsUnknown_AndKeptByFingerprintAndNames()
    {
        await using var host = await HostAsync();

        Assert.Equal("Unknown", await StateAsync(host.Sub("agent-1", "agent"), Body(Foreign)));

        var row = Assert.Single(await RowsAsync(host));
        Assert.Equal((Foreign, "foreign.example", (CertificateRequestId?)null), (row.Fingerprint, row.CertificateNames, row.CertificateRequestId));
    }

    [Fact]
    public async Task ARenewal_IsAnnounced_AlsoAcrossAReplacedRenewal()
    {
        await using var host = await HostAsync();
        var first = await SeedAsync(host, 30);
        var second = await SeedAsync(host, 20, r => { r.Status = CertificateRequestStatus.Revoked; r.RevokedAtUtc = DateTime.UtcNow; }, first.Id, "other.report.local");
        var agent = host.Sub("agent-1", "agent");
        Assert.Equal("Current", await StateAsync(agent, Body(first.LeafSha256!)));

        await SeedAsync(host, 10, null, second.Id, "third.report.local");

        Assert.Equal("RenewalAvailable", await StateAsync(agent, Body(first.LeafSha256!)));
    }

    [Fact]
    public async Task AnExpiredOrUnissuedRenewal_IsNotAnnounced()
    {
        await using var host = await HostAsync();
        var old = await SeedAsync(host, 30);
        await SeedAsync(host, 5, r => r.ValidTo = DateTime.UtcNow.AddDays(-1), old.Id, "expired.report.local");
        await SeedAsync(host, 5, r => r.Status = CertificateRequestStatus.Approved, old.Id, "approved.report.local");

        Assert.Equal("Current", await StateAsync(host.Sub("agent-1", "agent"), Body(old.LeafSha256!)));
    }

    [Fact]
    public async Task ARepeat_OnlyMovesTheTime_AChangeIsAudited_AndALateReportChangesNothing()
    {
        await using var host = await HostAsync();
        var request = await SeedAsync(host, 10);
        var agent = host.Sub("agent-1", "agent");
        var earlier = DateTime.UtcNow.AddHours(-2);
        await StateAsync(agent, Body(request.LeafSha256!, seenAtUtc: earlier));
        await StateAsync(agent, Body(request.LeafSha256!));
        Assert.Single(_audit.Entries, e => e.Action == "DeploymentReported");
        var row = Assert.Single(await RowsAsync(host));
        Assert.Equal(earlier, row.SinceUtc, TimeSpan.FromSeconds(1));
        Assert.True(row.LastSeenUtc > earlier.AddHours(1));

        await StateAsync(agent, Body(Foreign, seenAtUtc: earlier));
        Assert.Equal(request.LeafSha256, Assert.Single(await RowsAsync(host)).Fingerprint);
        await using (var db = host.Kit.Database.CreateContext())
            Assert.True((await db.DeploymentObservations.SingleAsync(Ct)).LastSeenUtc > earlier.AddHours(1));

        await StateAsync(agent, Body(Foreign));
        Assert.Equal(Foreign, Assert.Single(await RowsAsync(host)).Fingerprint);
        Assert.Equal(2, _audit.Entries.Count(e => e.Action == "DeploymentReported"));
    }

    [Fact]
    public async Task ASightingInTheFuture_IsStoredAsNow_AndAgentsAndFilesAreKeptApart()
    {
        await using var host = await HostAsync();
        await StateAsync(host.Sub("agent-1", "agent"), Body(Foreign, seenAtUtc: DateTime.UtcNow.AddDays(3)));
        await StateAsync(host.Sub("agent-1", "agent"), Body(Foreign, port: null));
        await StateAsync(host.Sub("agent-2", "agent"), Body(Foreign));

        var rows = await RowsAsync(host);
        Assert.Equal([0, 443, 443], rows.Select(r => r.Port));
        Assert.All(rows, r => Assert.True(r.LastSeenUtc <= DateTime.UtcNow));
    }

    [Fact]
    public async Task OneReporter_KeepsABoundedNumberOfTargets()
    {
        await using var host = await HostAsync();
        await using (var db = host.Kit.Database.CreateContext())
        {
            db.DeploymentReports.AddRange(Enumerable.Range(0, DeploymentReports.MaxPerReporter).Select(i => new DeploymentReport
            {
                ReporterSubject = "agent-1", Name = $"n{i}.local", Address = "192.0.2.1", Port = 443, Fingerprint = Foreign,
                SinceUtc = DateTime.UtcNow.AddDays(-2), LastSeenUtc = DateTime.UtcNow.AddDays(-2)
            }));
            await db.SaveChangesAsync(Ct);
        }

        await StateAsync(host.Sub("agent-1", "agent"), Body(Foreign));

        var rows = await RowsAsync(host);
        Assert.Equal(DeploymentReports.MaxPerReporter, rows.Count);
        Assert.Contains(rows, r => r.Name == "www.report.local");
    }

    [Theory]
    [InlineData("""{"fingerprint":"abc","name":"www.x.local","address":"192.0.2.1"}""")]
    [InlineData("""{"fingerprint":"F","name":"*.x.local","address":"192.0.2.1"}""")]
    [InlineData("""{"fingerprint":"F","name":"www.x.local\n","address":"192.0.2.1"}""")]
    [InlineData("""{"fingerprint":"F","name":"www.x.local","address":"host"}""")]
    [InlineData("""{"fingerprint":"F","name":"www.x.local","address":"192.0.2.1","port":0}""")]
    [InlineData("""{"fingerprint":"F","name":"www.x.local","address":"192.0.2.1","certificateNames":["a\u001bb"]}""")]
    [InlineData("""{"fingerprint":"F","name":"www.x.local","address":"192.0.2.1","seenAtUtc":"2020-01-01T00:00:00Z"}""")]
    [InlineData("{}")]
    public async Task ABadReport_Is400(string json)
    {
        await using var host = await HostAsync();
        using var content = new StringContent(json.Replace("\"F\"", $"\"{Foreign}\""), System.Text.Encoding.UTF8, "application/json");
        using var response = await host.Sub("agent-1", "agent").PostAsync("/v1/deployment-reports", content, Ct);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }
}
