using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Qertum.Services.Deployment.Geolocation;

namespace Qertum.Tests.Deployment;

/// <summary>
/// Reads the real pinned database when it has been downloaded to .cache/geoip/, so a schema change
/// in a new DB-IP month shows up before an image ships. Skipped without the file (CI does not download 59 MB).
/// </summary>
public sealed class GeoLocatorRealDatabaseTests
{
    private static string? DatabasePath()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, ".cache", "geoip", "dbip-city-lite.mmdb");
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }

    [Fact]
    public void ThePinnedDatabase_PlacesAKnownPublicAddress()
    {
        var path = DatabasePath();
        if (path is null) Assert.Skip("No .cache/geoip/dbip-city-lite.mmdb (the file pinned in the deploy Dockerfiles, stage geoip).");

        using var locator = new GeoLocator(Options.Create(new GeolocationOptions { DatabasePath = path! }), NullLogger<GeoLocator>.Instance);
        Assert.True(locator.Info.Available);
        var place = locator.Locate(IPAddress.Parse("8.8.8.8"));
        Assert.NotNull(place);
        Assert.Equal("US", place.CountryCode);
        Assert.False(string.IsNullOrEmpty(place.City));
        Assert.InRange(place.Latitude, -90, 90);
        Assert.Null(locator.Locate(IPAddress.Parse("10.0.0.1")));
    }
}
