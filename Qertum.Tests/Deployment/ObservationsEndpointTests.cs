using Microsoft.Extensions.DependencyInjection.Extensions;
using System.Net.Http.Json;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Services;
using Qertum.Tests.Issuers;

namespace Qertum.Tests.Deployment;

public sealed class ObservationsEndpointTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static async Task<CertificateRequestId> SeedAsync(IssuerApiHost host)
    {
        using var scope = host.Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
        var request = new CertificateRequest { CommonName = "obs.contoso.local", RequestedBy = "seed", Type = "WebServer", Status = CertificateRequestStatus.Issued };
        db.CertificateRequests.Add(request);
        var t = new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);
        db.DeploymentObservations.AddRange(
            new DeploymentObservation { CertificateRequestId = request.Id, Source = DeploymentObservationSource.EstPeer, Address = "198.51.100.7", FirstSeenUtc = t, LastSeenUtc = t },
            new DeploymentObservation { CertificateRequestId = request.Id, Source = DeploymentObservationSource.Retrieved, FirstSeenUtc = t, LastSeenUtc = t.AddDays(2) },
            new DeploymentObservation { CertificateRequestId = request.Id, Source = DeploymentObservationSource.AcmeValidation, Address = "203.0.113.9", Identifier = "obs.contoso.local", FirstSeenUtc = t, LastSeenUtc = t.AddDays(1) },
            new DeploymentObservation { CertificateRequestId = request.Id, Source = DeploymentObservationSource.Acknowledgement, Address = "192.0.2.44", Identifier = "obs.contoso.local", FirstSeenUtc = t, LastSeenUtc = t.AddDays(3) });
        await db.SaveChangesAsync(Ct);
        return request.Id;
    }

    [Fact]
    public async Task AViewer_ReadsTheList_NewestFirst_WithExactlyEightFields()
    {
        await using var host = new IssuerApiHost();
        var id = await SeedAsync(host);
        await host.GrantAsync("viewer", AppPermissions.CertificatesView);

        var response = await host.Role("viewer").GetAsync($"/v1/certificate-requests/{id}/observations", Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Ct));
        var rows = doc.RootElement.EnumerateArray().ToList();
        Assert.Equal(["Acknowledgement", "Retrieved", "AcmeValidation", "EstPeer"], rows.Select(r => r.GetProperty("source").GetString()));
        Assert.Equal([true, false, false, false], rows.Select(r => r.GetProperty("reported").GetBoolean()));
        foreach (var row in rows)
            Assert.Equal(["address", "firstSeenUtc", "identifier", "lastSeenUtc", "location", "reported", "site", "source"],
                row.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task AnUnknownRequest_Is404()
    {
        await using var host = new IssuerApiHost();
        Assert.Equal(HttpStatusCode.NotFound,
            (await host.Admin().GetAsync($"/v1/certificate-requests/{Guid.NewGuid()}/observations", Ct)).StatusCode);
    }

    [Fact]
    public async Task WithoutAToken_Is401()
    {
        await using var host = new IssuerApiHost();
        var id = await SeedAsync(host);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await host.Anonymous().GetAsync($"/v1/certificate-requests/{id}/observations", Ct)).StatusCode);
    }

    [Fact]
    public async Task WithoutView_Is403()
    {
        await using var host = new IssuerApiHost();
        var id = await SeedAsync(host);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await host.Role("nobody").GetAsync($"/v1/certificate-requests/{id}/observations", Ct)).StatusCode);
    }

    [Fact]
    public async Task EachAddress_IsPlacedAtTheMostSpecificSite_OrUnlocated()
    {
        await using var host = new IssuerApiHost();
        var id = await SeedAsync(host);
        var wide = (await host.Admin().PostAsJsonAsync("/v1/sites", new { name = "Wide", latitude = 1.0, longitude = 1.0, ranges = new[] { "192.0.0.0/8" } }, Ct)).StatusCode;
        var narrow = (await host.Admin().PostAsJsonAsync("/v1/sites", new { name = "Narrow", latitude = 1.0, longitude = 1.0, ranges = new[] { "192.0.2.0/24" } }, Ct)).StatusCode;
        Assert.Equal(HttpStatusCode.Created, wide);
        Assert.Equal(HttpStatusCode.Created, narrow);

        using var doc = JsonDocument.Parse(await host.Admin().GetStringAsync($"/v1/certificate-requests/{id}/observations", Ct));
        string? SiteOf(string source) => doc.RootElement.EnumerateArray().Single(r => r.GetProperty("source").GetString() == source)
            .GetProperty("site") is { ValueKind: JsonValueKind.Object } site ? site.GetProperty("name").GetString() : null;

        Assert.Equal("Narrow", SiteOf("Acknowledgement"));
        Assert.Null(SiteOf("EstPeer"));
        Assert.Null(SiteOf("Retrieved"));
        Assert.Null(SiteOf("AcmeValidation"));
    }

    [Fact]
    public async Task Location_IsTheSiteFirst_ThenGeolocationForPublicAddresses_ElseNull()
    {
        var dir = Directory.CreateTempSubdirectory("qertum-geo-").FullName;
        try
        {
            var path = Path.Combine(dir, "geo.mmdb");
            File.WriteAllBytes(path, MmdbFixtureWriter.Build([
                ("203.0.113.0/24", MmdbFixtureWriter.City("Docville", "ZZ", "Docland", 1, 1)),
                ("95.216.0.0/16", MmdbFixtureWriter.City("Helsinki", "FI", "Finland", 60.1699, 24.9384))
            ], DateTimeOffset.UtcNow));
            await using var host = new IssuerApiHost(services =>
            {
                services.RemoveAll<Qertum.Services.Deployment.Geolocation.IGeoLocator>();
                services.AddSingleton<Qertum.Services.Deployment.Geolocation.IGeoLocator>(new Qertum.Services.Deployment.Geolocation.GeoLocator(
                    Microsoft.Extensions.Options.Options.Create(new Qertum.Services.Deployment.Geolocation.GeolocationOptions { DatabasePath = path }),
                    Microsoft.Extensions.Logging.Abstractions.NullLogger<Qertum.Services.Deployment.Geolocation.GeoLocator>.Instance));
            });
            var id = await SeedAsync(host);
            await using (var db = host.Kit.Database.CreateContext())
            {
                var t = new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);
                db.DeploymentObservations.Add(new DeploymentObservation { CertificateRequestId = id, Source = DeploymentObservationSource.Probe, Address = "95.216.3.4", Identifier = "obs.contoso.local", FirstSeenUtc = t, LastSeenUtc = t.AddDays(4) });
                await db.SaveChangesAsync(Ct);
            }
            Assert.Equal(HttpStatusCode.Created, (await host.Admin().PostAsJsonAsync("/v1/sites", new { name = "Lab", latitude = 61.5, longitude = 23.8, ranges = new[] { "192.0.2.0/24" } }, Ct)).StatusCode);

            using var doc = JsonDocument.Parse(await host.Admin().GetStringAsync($"/v1/certificate-requests/{id}/observations", Ct));
            JsonElement LocationOf(string source) => doc.RootElement.EnumerateArray().Single(r => r.GetProperty("source").GetString() == source).GetProperty("location");

            var probe = LocationOf("Probe");
            Assert.Equal("Geolocation", probe.GetProperty("source").GetString());
            Assert.Equal("Helsinki", probe.GetProperty("name").GetString());
            Assert.Equal("FI", probe.GetProperty("countryCode").GetString());
            Assert.Equal(60.1699, probe.GetProperty("latitude").GetDouble());

            var site = LocationOf("Acknowledgement");
            Assert.Equal("Site", site.GetProperty("source").GetString());
            Assert.Equal("Lab", site.GetProperty("name").GetString());
            Assert.Equal(61.5, site.GetProperty("latitude").GetDouble());

            // 203.0.113.0/24 is documentation space: never looked up even though the fixture has it.
            Assert.Equal(JsonValueKind.Null, LocationOf("AcmeValidation").ValueKind);
            Assert.Equal(JsonValueKind.Null, LocationOf("Retrieved").ValueKind);
            Assert.Equal(JsonValueKind.Null, LocationOf("EstPeer").ValueKind);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
