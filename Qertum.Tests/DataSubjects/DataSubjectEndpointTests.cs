using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Qertum.Services;
using Qertum.Services.Approvals;
using Qertum.Services.DataSubjects;
using Qertum.Tests.BulkOperations;
using Qertum.Tests.Issuers;

namespace Qertum.Tests.DataSubjects;

public sealed class DataSubjectEndpointTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static (IssuerApiHost Host, RecordingAudit Audit) Host()
    {
        var audit = new RecordingAudit();
        return (new IssuerApiHost(services =>
        {
            services.RemoveAll<IAuditLogService>();
            services.AddSingleton<IAuditLogService>(audit);
        }), audit);
    }

    private static async Task<CertificateRequestId> SeedAsync(IssuerApiHost host)
    {
        await using var db = host.Kit.Database.CreateContext();
        var request = new CertificateRequest
        {
            CommonName = "www.contoso.example", RequestedBy = "alice", Status = CertificateRequestStatus.Issued,
            Metadata = new CertificateMetadata { ContactEmail = "alice@contoso.example" }, CreatedAtUtc = DateTime.UtcNow
        };
        db.CertificateRequests.Add(request);
        db.DeploymentObservations.Add(new DeploymentObservation
        {
            CertificateRequestId = request.Id, Source = DeploymentObservationSource.EstPeer, Address = "192.0.2.10",
            FirstSeenUtc = DateTime.UtcNow, LastSeenUtc = DateTime.UtcNow
        });
        await db.SaveChangesAsync(Ct);
        return request.Id;
    }

    private static readonly object Alice = new { name = "alice", email = "alice@contoso.example", address = "192.0.2.10" };

    [Fact]
    public async Task Export_ListsTheRecords_AndAuditsTheFieldsNeverTheValues()
    {
        var (host, audit) = Host();
        await using var _h = host;
        await SeedAsync(host);

        var response = await host.Admin().PostAsJsonAsync("/v1/data-subjects/export", Alice, Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var report = await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
        var fields = report.GetProperty("records").EnumerateArray().Select(r => r.GetProperty("field").GetString()).Order().ToList();
        Assert.Equal(["Address", "Metadata.ContactEmail", "RequestedBy"], fields);
        Assert.NotEmpty(report.GetProperty("notCovered").EnumerateArray());
        var entry = Assert.Single(audit.Entries, e => e.Action == "DataSubjectExported");
        Assert.Equal("fields: name, email, address; records: 3", entry.Detail);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"name":"  "}""")]
    [InlineData("""{"address":"not-an-ip"}""")]
    public async Task Export_WithoutAUsableField_Is400(string body)
    {
        var (host, _) = Host();
        await using var _h = host;

        using var content = new StringContent(body, System.Text.Encoding.UTF8, "application/json");
        var response = await host.Admin().PostAsync("/v1/data-subjects/export", content, Ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task NonAdmins_AreRefused_EvenWithEveryPermission()
    {
        var (host, _) = Host();
        await using var _h = host;
        await host.GrantAsync("operator", AppPermissions.CertificatesView, AppPermissions.CertificatesManage, AppPermissions.SettingsEdit);
        var client = host.Role("operator");

        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/v1/data-subjects/export", Alice, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("/v1/data-subjects/erasures", Alice, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync($"/v1/data-subjects/erasures/{Guid.NewGuid()}/execute", null, Ct)).StatusCode);
    }

    [Fact]
    public async Task Erasure_CreateThenExecuteOnce_ClearsTheQuery_AndKeepsCounts()
    {
        var (host, audit) = Host();
        await using var _h = host;
        var id = await SeedAsync(host);
        var admin = host.Admin();

        var created = await admin.PostAsJsonAsync("/v1/data-subjects/erasures", Alice, Ct);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var body = await created.Content.ReadFromJsonAsync<JsonElement>(Ct);
        var erasureId = body.GetProperty("id").GetString();
        Assert.Equal(3, body.GetProperty("preview").GetProperty("records").GetArrayLength());
        var pending = await admin.GetFromJsonAsync<JsonElement>($"/v1/data-subjects/erasures/{erasureId}", Ct);
        Assert.Equal("Pending", pending.GetProperty("status").GetString());
        Assert.False(pending.TryGetProperty("queryJson", out _));

        var executed = await admin.PostAsync($"/v1/data-subjects/erasures/{erasureId}/execute", null, Ct);

        Assert.Equal(HttpStatusCode.OK, executed.StatusCode);
        var result = await executed.Content.ReadFromJsonAsync<JsonElement>(Ct);
        Assert.Equal(1, result.GetProperty("erased").GetProperty("CertificateRequests").GetInt32());
        Assert.Equal(1, result.GetProperty("erased").GetProperty("DeploymentObservations").GetInt32());
        Assert.Equal(1, result.GetProperty("keptCount").GetInt32());   // RequestedBy: CA evidence
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsync($"/v1/data-subjects/erasures/{erasureId}/execute", null, Ct)).StatusCode);

        await using var db = host.Kit.Database.CreateContext();
        var row = await db.DataSubjectErasures.SingleAsync(Ct);
        Assert.Equal((DataSubjectErasureStatus.Executed, (string?)null), (row.Status, row.QueryJson));
        Assert.Null((await db.CertificateRequests.SingleAsync(r => r.Id == id, Ct)).Metadata.ContactEmail);
        Assert.False(await db.DeploymentObservations.AnyAsync(Ct));
        Assert.All(audit.Entries.Where(e => e.Action.StartsWith("DataSubject", StringComparison.Ordinal)),
            e => Assert.DoesNotContain("alice", e.Detail ?? "", StringComparison.OrdinalIgnoreCase));
        Assert.Single(audit.Entries, e => e.Action == "DataSubjectErased");
    }

    [Fact]
    public async Task AnErasureOlderThan24Hours_Expires_AndForgetsTheQuery()
    {
        var (host, _) = Host();
        await using var _h = host;
        await SeedAsync(host);
        var created = await (await host.Admin().PostAsJsonAsync("/v1/data-subjects/erasures", Alice, Ct)).Content.ReadFromJsonAsync<JsonElement>(Ct);
        var erasureId = Guid.Parse(created.GetProperty("id").GetString()!);
        await using (var db = host.Kit.Database.CreateContext())
            await db.DataSubjectErasures.Where(e => e.Id == erasureId)
                .ExecuteUpdateAsync(set => set.SetProperty(e => e.CreatedAtUtc, DateTime.UtcNow.AddHours(-25)), Ct);

        var response = await host.Admin().PostAsync($"/v1/data-subjects/erasures/{erasureId}/execute", null, Ct);

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        await using var check = host.Kit.Database.CreateContext();
        var row = await check.DataSubjectErasures.SingleAsync(Ct);
        Assert.Equal((DataSubjectErasureStatus.Expired, (string?)null), (row.Status, row.QueryJson));
        Assert.True(await check.DeploymentObservations.AnyAsync(Ct));
    }

    [Fact]
    public async Task UnknownErasure_Is404()
    {
        var (host, _) = Host();
        await using var _h = host;
        Assert.Equal(HttpStatusCode.NotFound, (await host.Admin().GetAsync($"/v1/data-subjects/erasures/{Guid.NewGuid()}", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await host.Admin().PostAsync($"/v1/data-subjects/erasures/{Guid.NewGuid()}/execute", null, Ct)).StatusCode);
    }

    [Fact]
    public async Task Sweep_ExpiresStalePending_AndDeletesOldFinished()
    {
        var database = SharedInMemoryDatabase.Create(createSchema: true);
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 9, 12, 0, 0, TimeSpan.Zero));
        var now = clock.GetUtcNow().UtcDateTime;
        await using (var db = database.CreateContext())
        {
            db.DataSubjectErasures.AddRange(
                new DataSubjectErasure { QueryJson = "{}", Status = DataSubjectErasureStatus.Pending, CreatedAtUtc = now.AddHours(-25) },
                new DataSubjectErasure { QueryJson = "{}", Status = DataSubjectErasureStatus.Pending, CreatedAtUtc = now.AddHours(-1) },
                new DataSubjectErasure { Status = DataSubjectErasureStatus.Executed, CreatedAtUtc = now.AddDays(-400), FinishedAtUtc = now.AddDays(-366) },
                new DataSubjectErasure { Status = DataSubjectErasureStatus.Executed, CreatedAtUtc = now.AddDays(-10), FinishedAtUtc = now.AddDays(-10) });
            await db.SaveChangesAsync(Ct);
        }
        await using var context = database.CreateContext();
        var erasures = new DataSubjectErasures(context, new DataSubjectService(context, clock), new RecordingAudit(),
            Options.Create(new ApprovalOptions()), clock);

        var (expired, deleted) = await erasures.SweepAsync(Ct);

        Assert.Equal((1, 1), (expired, deleted));
        Assert.Equal(1, await context.DataSubjectErasures.CountAsync(e => e.QueryJson != null, Ct));
    }
}
