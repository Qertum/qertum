using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Qertum.Services;
using Qertum.Tests.Issuers;

namespace Qertum.Tests.Deployment;

public sealed class GeolocationEndpointTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task AViewer_ReadsTheDatabaseInfo_OffWithoutAFile()
    {
        await using var host = new IssuerApiHost();
        await host.GrantAsync("viewer", AppPermissions.CertificatesView);

        var info = await host.Role("viewer").GetFromJsonAsync<JsonElement>("/v1/geolocation", Ct);

        Assert.False(info.GetProperty("available").GetBoolean());
        Assert.Equal(JsonValueKind.Null, info.GetProperty("databaseBuildDateUtc").ValueKind);
        Assert.Equal("DB-IP Lite (city)", info.GetProperty("source").GetString());
        Assert.Contains("CC BY 4.0", info.GetProperty("attribution").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task WithoutViewOrToken_IsRefused()
    {
        await using var host = new IssuerApiHost();
        await host.GrantAsync("agent", AppPermissions.DeploymentsReport);

        Assert.Equal(HttpStatusCode.Forbidden, (await host.Role("agent").GetAsync("/v1/geolocation", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.Anonymous().GetAsync("/v1/geolocation", Ct)).StatusCode);
    }
}
