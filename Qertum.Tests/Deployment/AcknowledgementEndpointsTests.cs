using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Qertum.Services;
using Qertum.Services.Deployment.Probe;
using Qertum.Tests.BulkOperations;
using Qertum.Tests.Issuers;

namespace Qertum.Tests.Deployment;

public sealed class AcknowledgementEndpointsTests
{
    private const string Owner = "sub-owner";
    private const string PqcFingerprint = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static string Route(CertificateRequestId id) => $"/v1/certificate-requests/{id}/acknowledgements";

    private static (IssuerApiHost Host, RecordingAudit Audit) Host()
    {
        var audit = new RecordingAudit();
        return (new IssuerApiHost(services =>
        {
            services.RemoveAll<IAuditLogService>();
            services.AddSingleton<IAuditLogService>(audit);
        }), audit);
    }

    /// <summary>An issued certificate for www.ack.local and *.apps.ack.local owned by <see cref="Owner"/>; returns its id and leaf fingerprint.</summary>
    private static async Task<(CertificateRequestId Id, string Fingerprint)> SeedAsync(IssuerApiHost host,
        CertificateRequestStatus status = CertificateRequestStatus.Issued)
    {
        using var scope = host.Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
        var request = new CertificateRequest
        {
            CommonName = "www.ack.local", RequestedBy = "owner", RequestedBySubject = Owner, Type = "WebServer", Status = status,
            CertificatePem = ProbeEligibilityTests.Pem("www.ack.local", b =>
            {
                b.AddDnsName("www.ack.local");
                b.AddDnsName("*.apps.ack.local");
            }),
            ValidFrom = DateTime.UtcNow.AddDays(-1), ValidTo = DateTime.UtcNow.AddDays(30)
        };
        db.CertificateRequests.Add(request);
        CertificateMatchData.Fill(request, db);
        request.PqcLeafSha256 = PqcFingerprint;
        await db.SaveChangesAsync(Ct);
        return (request.Id, request.LeafSha256!);
    }

    private static async Task<List<DeploymentObservation>> RowsAsync(IssuerApiHost host, CertificateRequestId id)
    {
        await using var db = host.Kit.Database.CreateContext();
        return await db.DeploymentObservations.AsNoTracking().Where(o => o.CertificateRequestId == id).ToListAsync(Ct);
    }

    private static Task<HttpResponseMessage> PostAsync(HttpClient client, CertificateRequestId id, object body) =>
        client.PostAsJsonAsync(Route(id), body, Ct);

    [Fact]
    public async Task Owner_WithOnlyTheReportPermission_Records204_AndAudits()
    {
        var (host, audit) = Host();
        await using var _h = host;
        await host.GrantAsync("agent", AppPermissions.DeploymentsReport);
        var (id, fingerprint) = await SeedAsync(host);

        var response = await PostAsync(host.Sub(Owner, "agent"), id, new { fingerprint, name = "www.ack.local", address = "192.0.2.10" });

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        var row = Assert.Single(await RowsAsync(host, id));
        Assert.Equal(DeploymentObservationSource.Acknowledgement, row.Source);
        Assert.Equal("192.0.2.10", row.Address);
        Assert.Equal("www.ack.local", row.Identifier);
        var entry = Assert.Single(audit.Entries, e => e.Action == "DeploymentAcknowledged");
        Assert.DoesNotContain("192.0.2.10", entry.Detail ?? "", StringComparison.Ordinal);
        // The first report is also the certificate's first deployment evidence.
        Assert.Single(audit.Entries, e => e.Action == "DeploymentFirstSeen");
    }

    [Fact]
    public async Task ViewerWithoutTheReportPermission_Is403()
    {
        var (host, _) = Host();
        await using var _h = host;
        await host.GrantAsync("viewer", AppPermissions.CertificatesView, AppPermissions.CertificatesManage);
        var (id, fingerprint) = await SeedAsync(host);

        var response = await PostAsync(host.Sub(Owner, "viewer"), id, new { fingerprint, name = "www.ack.local", address = "192.0.2.10" });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(await RowsAsync(host, id));
    }

    [Fact]
    public async Task NonOwner_WithTheReportPermission_Is403_BeforeTheBodyIsRead()
    {
        var (host, _) = Host();
        await using var _h = host;
        await host.GrantAsync("agent", AppPermissions.DeploymentsReport);
        var (id, _) = await SeedAsync(host);

        var response = await PostAsync(host.Sub("sub-other", "agent"), id, new { });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Admin_WhoIsNotTheOwner_Records()
    {
        var (host, _) = Host();
        await using var _h = host;
        var (id, fingerprint) = await SeedAsync(host);

        var response = await PostAsync(host.Sub("sub-admin"), id, new { fingerprint, name = "www.ack.local", address = "192.0.2.10" });

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Single(await RowsAsync(host, id));
    }

    [Fact]
    public async Task UnknownRequest_Is404()
    {
        var (host, _) = Host();
        await using var _h = host;
        await host.GrantAsync("agent", AppPermissions.DeploymentsReport);

        var response = await PostAsync(host.Sub(Owner, "agent"), new CertificateRequestId(Guid.NewGuid()), new { });

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task WithoutAToken_Is401()
    {
        var (host, _) = Host();
        await using var _h = host;
        var (id, _) = await SeedAsync(host);
        Assert.Equal(HttpStatusCode.Unauthorized, (await PostAsync(host.Anonymous(), id, new { })).StatusCode);
    }

    [Theory]
    [InlineData(null, "www.ack.local", "192.0.2.10")]
    [InlineData("abc", "www.ack.local", "192.0.2.10")]
    [InlineData("FP", null, "192.0.2.10")]
    [InlineData("FP", "www.ack.local", null)]
    [InlineData("FP", "www.ack.local", "not-an-ip")]
    [InlineData("FP", "www.ack.local", "www.ack.local")]
    public async Task MissingOrMalformedFields_Are400(string? fingerprint, string? name, string? address)
    {
        var (host, _) = Host();
        await using var _h = host;
        var (id, real) = await SeedAsync(host);

        var response = await PostAsync(host.Sub(Owner), id, new { fingerprint = fingerprint == "FP" ? real : fingerprint, name, address });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(await RowsAsync(host, id));
    }

    [Fact]
    public async Task NotIssued_Is409()
    {
        var (host, _) = Host();
        await using var _h = host;
        var (id, fingerprint) = await SeedAsync(host, CertificateRequestStatus.Revoked);

        var response = await PostAsync(host.Sub(Owner), id, new { fingerprint, name = "www.ack.local", address = "192.0.2.10" });

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Empty(await RowsAsync(host, id));
    }

    [Fact]
    public async Task WrongFingerprint_Is422()
    {
        var (host, _) = Host();
        await using var _h = host;
        var (id, _) = await SeedAsync(host);

        var response = await PostAsync(host.Sub(Owner), id, new { fingerprint = new string('a', 64), name = "www.ack.local", address = "192.0.2.10" });

        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
        Assert.Empty(await RowsAsync(host, id));
    }

    [Theory]
    [InlineData("other.ack.local")]
    [InlineData("a.b.apps.ack.local")]
    [InlineData("apps.ack.local")]
    public async Task NameNotOnTheCertificate_Is422(string name)
    {
        var (host, _) = Host();
        await using var _h = host;
        var (id, fingerprint) = await SeedAsync(host);

        var response = await PostAsync(host.Sub(Owner), id, new { fingerprint, name, address = "192.0.2.10" });

        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
    }

    [Fact]
    public async Task UppercaseOrColonFingerprint_AndTrailingDotUppercaseName_AreNormalized()
    {
        var (host, _) = Host();
        await using var _h = host;
        var (id, fingerprint) = await SeedAsync(host);
        var colons = string.Join(':', Enumerable.Range(0, 32).Select(i => fingerprint.Substring(i * 2, 2))).ToUpperInvariant();

        Assert.Equal(HttpStatusCode.NoContent,
            (await PostAsync(host.Sub(Owner), id, new { fingerprint = colons, name = "WWW.Ack.Local.", address = "192.0.2.10" })).StatusCode);

        Assert.Equal("www.ack.local", Assert.Single(await RowsAsync(host, id)).Identifier);
    }

    [Fact]
    public async Task NameUnderAWildcard_OneLabel_IsAccepted()
    {
        var (host, _) = Host();
        await using var _h = host;
        var (id, fingerprint) = await SeedAsync(host);

        var response = await PostAsync(host.Sub(Owner), id, new { fingerprint, name = "billing.apps.ack.local", address = "192.0.2.10" });

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal("billing.apps.ack.local", Assert.Single(await RowsAsync(host, id)).Identifier);
    }

    [Fact]
    public async Task Ipv4MappedAddress_RepeatedReport_IsOneIpv4Row()
    {
        var (host, _) = Host();
        await using var _h = host;
        var (id, fingerprint) = await SeedAsync(host);

        await PostAsync(host.Sub(Owner), id, new { fingerprint, name = "www.ack.local", address = "::ffff:192.0.2.10" });
        await PostAsync(host.Sub(Owner), id, new { fingerprint, name = "www.ack.local", address = "192.0.2.10" });

        Assert.Equal("192.0.2.10", Assert.Single(await RowsAsync(host, id)).Address);
    }

    [Fact]
    public async Task PqcLeafFingerprint_IsAccepted()
    {
        var (host, _) = Host();
        await using var _h = host;
        var (id, _) = await SeedAsync(host);

        var response = await PostAsync(host.Sub(Owner), id, new { fingerprint = PqcFingerprint, name = "www.ack.local", address = "2001:db8::1" });

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
    }
}
