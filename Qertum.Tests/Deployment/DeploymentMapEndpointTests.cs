using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Qertum.Services;
using Qertum.Services.Deployment.Geolocation;
using Qertum.Tests.Issuers;

namespace Qertum.Tests.Deployment;

public sealed class DeploymentMapEndpointTests : IDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private readonly string dir = Directory.CreateTempSubdirectory("qertum-map-").FullName;

    public void Dispose() => Directory.Delete(dir, recursive: true);

    private IssuerApiHost Host()
    {
        var path = Path.Combine(dir, "geo.mmdb");
        File.WriteAllBytes(path, MmdbFixtureWriter.Build([
            ("95.216.0.0/16", MmdbFixtureWriter.City("Helsinki", "FI", "Finland", 60.17, 24.94)),
            ("2a01:4f9::/32", MmdbFixtureWriter.City("Nuremberg", "DE", "Germany", 49.45, 11.08))
        ], DateTimeOffset.UtcNow));
        return new IssuerApiHost(services =>
        {
            services.RemoveAll<IGeoLocator>();
            services.AddSingleton<IGeoLocator>(new GeoLocator(Options.Create(new GeolocationOptions { DatabasePath = path }), NullLogger<GeoLocator>.Instance));
        });
    }

    private sealed record Seeded(CertificateRequestId A, CertificateRequestId B, CertificateRequestId C);

    private static async Task<Seeded> SeedAsync(IssuerApiHost host)
    {
        Assert.Equal(HttpStatusCode.Created, (await host.Admin().PostAsJsonAsync("/v1/sites",
            new { name = "Lab", latitude = 61.5, longitude = 23.8, ranges = new[] { "192.0.2.0/24" } }, Ct)).StatusCode);
        var t = new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);
        CertificateRequest Cert(string cn, string type = "WebServer", CertificateRequestStatus status = CertificateRequestStatus.Issued, DateTime? validTo = null, string? team = null)
        {
            var r = new CertificateRequest { CommonName = cn, RequestedBy = "seed", Type = type, Status = status, ValidTo = validTo ?? DateTime.UtcNow.AddDays(90) };
            r.Metadata = new CertificateMetadata { OwnerTeam = team };
            return r;
        }
        DeploymentObservation Obs(CertificateRequest r, DeploymentObservationSource s, string address) =>
            new() { CertificateRequestId = r.Id, Source = s, Address = address, Identifier = s == DeploymentObservationSource.EstPeer ? null : r.CommonName, FirstSeenUtc = t, LastSeenUtc = t };
        ProbeTarget Target(CertificateRequest r, string address, ProbeState state) =>
            new() { CertificateRequestId = r.Id, Name = r.CommonName, Address = address, Port = 443, State = state, StateSinceUtc = t, LastCheckedUtc = t };

        var a = Cert("a.contoso.example", team: "Payments");
        var b = Cert("b.contoso.example", type: "ClientAuth");
        var c = Cert("c.contoso.example");
        var d = Cert("d.contoso.example");
        var revoked = Cert("revoked.contoso.example", status: CertificateRequestStatus.Revoked);
        var expired = Cert("expired.contoso.example", validTo: DateTime.UtcNow.AddDays(-1));
        var refused = Cert("refused.contoso.example");
        await using var db = host.Kit.Database.CreateContext();
        db.CertificateRequests.AddRange(a, b, c, d, revoked, expired, refused);
        db.DeploymentObservations.AddRange(
            Obs(a, DeploymentObservationSource.Probe, "95.216.3.4"),
            Obs(a, DeploymentObservationSource.Acknowledgement, "192.0.2.10"),
            Obs(d, DeploymentObservationSource.EstPeer, "10.1.2.3"),
            Obs(revoked, DeploymentObservationSource.Probe, "95.216.1.1"),
            Obs(expired, DeploymentObservationSource.Probe, "95.216.1.2"));
        db.ProbeTargets.AddRange(
            Target(a, "95.216.3.4", ProbeState.Current),
            Target(b, "95.216.9.9", ProbeState.Stale),
            Target(c, "2a01:4f9::1", ProbeState.Unreachable),
            Target(refused, "95.216.7.7", ProbeState.NotAllowed));
        await db.SaveChangesAsync(Ct);
        return new Seeded(a.Id, b.Id, c.Id);
    }

    private static async Task<JsonElement> MapAsync(IssuerApiHost host, string query = "")
    {
        await host.GrantAsync("viewer", AppPermissions.CertificatesView);
        var response = await host.Role("viewer").GetAsync("/v1/deployment-map" + query, Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync(Ct)).RootElement;
    }

    private static string Name(JsonElement point) => point.GetProperty("location").GetProperty("name").GetString()!;

    [Fact]
    public async Task Points_GroupBySiteAndCity_WithTheWorstState_AndOnlyIssuedUnexpiredCertificates()
    {
        await using var host = Host();
        var seeded = await SeedAsync(host);

        var map = await MapAsync(host);
        var points = map.GetProperty("points").EnumerateArray().ToList();

        Assert.Equal(["Helsinki", "Lab", "Nuremberg"], points.Select(Name));
        var helsinki = points[0];
        Assert.Equal(2, helsinki.GetProperty("certificateCount").GetInt32());
        Assert.Equal("Stale", helsinki.GetProperty("state").GetString());
        Assert.Equal(1, helsinki.GetProperty("current").GetInt32());
        Assert.Equal(1, helsinki.GetProperty("stale").GetInt32());
        Assert.Equal("Geolocation", helsinki.GetProperty("location").GetProperty("source").GetString());
        Assert.Equal("FI", helsinki.GetProperty("location").GetProperty("countryCode").GetString());
        var certs = helsinki.GetProperty("certificates").EnumerateArray().ToList();
        Assert.Equal([seeded.B.Value.ToString(), seeded.A.Value.ToString()], certs.Select(x => x.GetProperty("id").GetString()));
        Assert.Equal(["Stale", "Current"], certs.Select(x => x.GetProperty("state").GetString()));
        Assert.Equal("b.contoso.example", certs[0].GetProperty("commonName").GetString());

        Assert.Equal("Site", points[1].GetProperty("location").GetProperty("source").GetString());
        Assert.Equal("Observed", points[1].GetProperty("state").GetString());
        Assert.Equal(61.5, points[1].GetProperty("location").GetProperty("latitude").GetDouble());
        Assert.Equal("Unreachable", points[2].GetProperty("state").GetString());

        Assert.Equal(1, map.GetProperty("unlocatedCertificates").GetInt32());
        Assert.True(map.GetProperty("geolocation").GetProperty("available").GetBoolean());
    }

    [Theory]
    [InlineData("?state=Stale", "Helsinki")]
    [InlineData("?template=clientauth", "Helsinki")]
    [InlineData("?ownerTeam=payments", "Helsinki,Lab")]
    [InlineData("?state=Unreachable", "Nuremberg")]
    public async Task Filters_KeepOnlyMatchingCertificates(string query, string expected)
    {
        await using var host = Host();
        await SeedAsync(host);

        var points = (await MapAsync(host, query)).GetProperty("points").EnumerateArray().ToList();

        Assert.Equal(expected.Split(','), points.Select(Name));
        Assert.All(points, p => Assert.Equal(1, p.GetProperty("certificateCount").GetInt32()));
    }

    [Fact]
    public async Task AnIssuerFilter_MatchesTheRequestsIssuer()
    {
        await using var host = Host();
        await SeedAsync(host);

        var points = (await MapAsync(host, $"?issuerId={Guid.NewGuid()}")).GetProperty("points");

        Assert.Equal(0, points.GetArrayLength());
    }

    [Fact]
    public async Task AnUnknownState_Is400_AndWithoutViewItIs403()
    {
        await using var host = Host();
        await host.GrantAsync("viewer", AppPermissions.CertificatesView);
        await host.GrantAsync("agent", AppPermissions.DeploymentsReport);

        Assert.Equal(HttpStatusCode.BadRequest, (await host.Role("viewer").GetAsync("/v1/deployment-map?state=Burning", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.Role("agent").GetAsync("/v1/deployment-map", Ct)).StatusCode);
    }
}
