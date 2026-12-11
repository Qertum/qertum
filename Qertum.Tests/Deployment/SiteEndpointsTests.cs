using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Qertum.Services;
using Qertum.Tests.BulkOperations;
using Qertum.Tests.Issuers;

namespace Qertum.Tests.Deployment;

public sealed class SiteEndpointsTests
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

    private static object Body(string name = "HQ", double? lat = 60.17, double? lon = 24.94, params string[] ranges) =>
        new { name, latitude = lat, longitude = lon, ranges = ranges.Length == 0 ? ["10.0.0.0/8"] : ranges };

    private static async Task<JsonElement> CreateAsync(IssuerApiHost host, object body)
    {
        var response = await host.Admin().PostAsJsonAsync("/v1/sites", body, Ct);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
    }

    [Fact]
    public async Task Admin_Creates_AndAViewerReadsIt()
    {
        var (host, audit) = Host();
        await using var _h = host;
        await host.GrantAsync("viewer", AppPermissions.CertificatesView);

        var created = await CreateAsync(host, Body(ranges: ["10.1.0.0/16", "10.0.0.5", "FD00::/8"]));
        var id = created.GetProperty("id").GetString();

        var list = await host.Role("viewer").GetFromJsonAsync<JsonElement>("/v1/sites", Ct);
        var site = Assert.Single(list.EnumerateArray());
        Assert.Equal("HQ", site.GetProperty("name").GetString());
        Assert.Equal(60.17, site.GetProperty("latitude").GetDouble());
        Assert.Equal(["10.0.0.5/32", "10.1.0.0/16", "fd00::/8"], site.GetProperty("ranges").EnumerateArray().Select(r => r.GetString()));
        Assert.Equal(HttpStatusCode.OK, (await host.Role("viewer").GetAsync($"/v1/sites/{id}", Ct)).StatusCode);
        Assert.Single(audit.Entries, e => e.Action == "SiteCreated");
    }

    [Fact]
    public async Task NonAdmin_CannotWrite()
    {
        var (host, _) = Host();
        await using var _h = host;
        await host.GrantAsync("ops", AppPermissions.CertificatesView, AppPermissions.SettingsEdit, AppPermissions.CertificatesManage);

        Assert.Equal(HttpStatusCode.Forbidden, (await host.Role("ops").PostAsJsonAsync("/v1/sites", Body(), Ct)).StatusCode);
    }

    [Fact]
    public async Task WithoutView_CannotRead()
    {
        var (host, _) = Host();
        await using var _h = host;
        await host.GrantAsync("agent", AppPermissions.DeploymentsReport);

        Assert.Equal(HttpStatusCode.Forbidden, (await host.Role("agent").GetAsync("/v1/sites", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Anonymous().GetAsync("/v1/sites", Ct)).StatusCode);
    }

    public static TheoryData<string, object> BadBodies => new()
    {
        { "no name", new { name = "", latitude = 1.0, longitude = 1.0, ranges = new[] { "10.0.0.0/8" } } },
        { "long name", new { name = new string('x', 101), latitude = 1.0, longitude = 1.0, ranges = new[] { "10.0.0.0/8" } } },
        { "control char", new { name = "a\u0007b", latitude = 1.0, longitude = 1.0, ranges = new[] { "10.0.0.0/8" } } },
        { "no latitude", new { name = "x", longitude = 1.0, ranges = new[] { "10.0.0.0/8" } } },
        { "latitude 91", new { name = "x", latitude = 91.0, longitude = 1.0, ranges = new[] { "10.0.0.0/8" } } },
        { "longitude -181", new { name = "x", latitude = 1.0, longitude = -181.0, ranges = new[] { "10.0.0.0/8" } } },
        { "no ranges", new { name = "x", latitude = 1.0, longitude = 1.0, ranges = Array.Empty<string>() } },
        { "host bits", new { name = "x", latitude = 1.0, longitude = 1.0, ranges = new[] { "10.1.2.3/16" } } },
        { "garbage", new { name = "x", latitude = 1.0, longitude = 1.0, ranges = new[] { "ten" } } },
        { "duplicate", new { name = "x", latitude = 1.0, longitude = 1.0, ranges = new[] { "10.0.0.5", "10.0.0.5/32" } } },
        { "too many", new { name = "x", latitude = 1.0, longitude = 1.0, ranges = Enumerable.Range(0, 101).Select(i => $"10.0.{i}.0/24").ToArray() } }
    };

    [Theory]
    [MemberData(nameof(BadBodies))]
    public async Task InvalidBodies_Are400(string why, object body)
    {
        var (host, _) = Host();
        await using var _h = host;
        Assert.True(HttpStatusCode.BadRequest == (await host.Admin().PostAsJsonAsync("/v1/sites", body, Ct)).StatusCode, why);
    }

    [Fact]
    public async Task NameTakenIgnoringCase_OrRangeHeldByAnotherSite_Is409()
    {
        var (host, _) = Host();
        await using var _h = host;
        await CreateAsync(host, Body("HQ", ranges: ["10.0.0.0/8"]));

        Assert.Equal(HttpStatusCode.Conflict, (await host.Admin().PostAsJsonAsync("/v1/sites", Body("hq", ranges: ["172.16.0.0/12"]), Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await host.Admin().PostAsJsonAsync("/v1/sites", Body("Lab", ranges: ["10.0.0.0/8"]), Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await host.Admin().PostAsJsonAsync("/v1/sites", Body("Lab", ranges: ["10.1.0.0/16"]), Ct)).StatusCode);
    }

    [Fact]
    public async Task Update_ReplacesTheSite_ANoOpWritesNothing_AndUnknownIs404()
    {
        var (host, audit) = Host();
        await using var _h = host;
        var id = (await CreateAsync(host, Body(ranges: ["10.0.0.0/8"]))).GetProperty("id").GetString();

        var response = await host.Admin().PutAsJsonAsync($"/v1/sites/{id}", Body("HQ2", 1, 2, "192.168.0.0/16"), Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var site = await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
        Assert.Equal("HQ2", site.GetProperty("name").GetString());
        Assert.Equal(["192.168.0.0/16"], site.GetProperty("ranges").EnumerateArray().Select(r => r.GetString()));
        var updated = Assert.Single(audit.Entries, e => e.Action == "SiteUpdated");
        Assert.Contains("10.0.0.0/8", updated.Detail);

        Assert.Equal(HttpStatusCode.OK, (await host.Admin().PutAsJsonAsync($"/v1/sites/{id}", Body("HQ2", 1, 2, "192.168.0.0/16"), Ct)).StatusCode);
        Assert.Single(audit.Entries, e => e.Action == "SiteUpdated");

        Assert.Equal(HttpStatusCode.NotFound, (await host.Admin().PutAsJsonAsync($"/v1/sites/{Guid.NewGuid()}", Body(), Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await host.Admin().GetAsync($"/v1/sites/{Guid.NewGuid()}", Ct)).StatusCode);
    }

    [Fact]
    public async Task Update_MayKeepItsOwnRanges_AndItsOwnNameInAnotherCase()
    {
        var (host, _) = Host();
        await using var _h = host;
        var id = (await CreateAsync(host, Body("HQ", ranges: ["10.0.0.0/8"]))).GetProperty("id").GetString();

        Assert.Equal(HttpStatusCode.OK, (await host.Admin().PutAsJsonAsync($"/v1/sites/{id}", Body("hq", ranges: ["10.0.0.0/8", "10.9.0.0/16"]), Ct)).StatusCode);
    }

    [Fact]
    public async Task Delete_RemovesTheSiteAndItsRanges_AndFreesTheRange()
    {
        var (host, audit) = Host();
        await using var _h = host;
        var id = (await CreateAsync(host, Body(ranges: ["10.0.0.0/8"]))).GetProperty("id").GetString();

        Assert.Equal(HttpStatusCode.NoContent, (await host.Admin().DeleteAsync($"/v1/sites/{id}", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await host.Admin().DeleteAsync($"/v1/sites/{id}", Ct)).StatusCode);
        await using (var db = host.Kit.Database.CreateContext())
            Assert.Equal(0, await db.SiteRanges.CountAsync(Ct));
        Assert.Single(audit.Entries, e => e.Action == "SiteDeleted");
        await CreateAsync(host, Body("Other", ranges: ["10.0.0.0/8"]));
    }
}
