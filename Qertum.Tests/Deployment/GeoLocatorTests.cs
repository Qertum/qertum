using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Qertum.Services;
using Qertum.Services.Deployment.Geolocation;

namespace Qertum.Tests.Deployment;

public sealed class GeoLocatorTests : IDisposable
{
    private static readonly DateTimeOffset Built = new(2026, 12, 1, 2, 42, 46, TimeSpan.Zero);
    private readonly string directory = Directory.CreateTempSubdirectory("qertum-geo-").FullName;

    public void Dispose() => Directory.Delete(directory, recursive: true);

    /// <summary>A fixture database; the 10.0.0.0/8 record proves private addresses are never looked up.</summary>
    internal static byte[] Fixture() => MmdbFixtureWriter.Build([
        ("95.216.0.0/16", MmdbFixtureWriter.City("Helsinki", "FI", "Finland", 60.1699, 24.9384)),
        ("2a01:4f9::/32", MmdbFixtureWriter.City("Nuremberg", "DE", "Germany", 49.4543, 11.0746)),
        ("10.0.0.0/8", MmdbFixtureWriter.City("Nowhere", "XX", "Private", 1, 1))
    ], Built);

    private GeoLocator Locator(byte[]? content)
    {
        var path = Path.Combine(directory, "geo.mmdb");
        if (content is not null) File.WriteAllBytes(path, content);
        return new GeoLocator(Options.Create(new GeolocationOptions { DatabasePath = path }), NullLogger<GeoLocator>.Instance);
    }

    [Fact]
    public void PublicIpv4_IsPlacedAtItsCity()
    {
        using var locator = Locator(Fixture());
        var place = locator.Locate(IPAddress.Parse("95.216.3.4"));

        Assert.Equal(new GeoLocation("FI", "Finland", "Helsinki", 60.1699, 24.9384), place);
    }

    [Fact]
    public void PublicIpv6_AndIpv4Mapped_AreLocated()
    {
        using var locator = Locator(Fixture());
        Assert.Equal("Nuremberg", locator.Locate(IPAddress.Parse("2a01:4f9::1"))?.City);
        Assert.Equal("Helsinki", locator.Locate(IPAddress.Parse("::ffff:95.216.3.4"))?.City);
    }

    [Theory]
    [InlineData("10.1.2.3")]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.169.254")]
    [InlineData("fd00::1")]
    [InlineData("192.0.2.1")]
    public void PrivateOrSpecialAddresses_AreNeverLookedUp(string address)
    {
        using var locator = Locator(Fixture());
        Assert.Null(locator.Locate(IPAddress.Parse(address)));
    }

    [Fact]
    public void AddressNotInTheDatabase_IsNull()
    {
        using var locator = Locator(Fixture());
        Assert.Null(locator.Locate(IPAddress.Parse("8.8.8.8")));
    }

    [Fact]
    public void Info_CarriesTheBuildDateAndAttribution()
    {
        using var locator = Locator(Fixture());
        var info = locator.Info;

        Assert.True(info.Available);
        Assert.Equal(Built.UtcDateTime, info.DatabaseBuildDateUtc);
        Assert.Equal("DB-IP Lite (city)", info.Source);
        Assert.Contains("db-ip.com", info.Attribution, StringComparison.Ordinal);
        Assert.Equal("https://creativecommons.org/licenses/by/4.0/", info.LicenseUrl);
    }

    [Fact]
    public void MissingFile_IsOff_NeverThrows()
    {
        using var locator = Locator(null);
        Assert.False(locator.Info.Available);
        Assert.Null(locator.Info.DatabaseBuildDateUtc);
        Assert.Null(locator.Locate(IPAddress.Parse("95.216.3.4")));
    }

    [Fact]
    public void UnreadableFile_IsOff_NeverThrows()
    {
        using var locator = Locator("not a database"u8.ToArray());
        Assert.False(locator.Info.Available);
        Assert.Null(locator.Locate(IPAddress.Parse("95.216.3.4")));
    }

    [Fact]
    public void EmptyPath_IsOff()
    {
        using var locator = new GeoLocator(Options.Create(new GeolocationOptions()), NullLogger<GeoLocator>.Instance);
        Assert.False(locator.Info.Available);
    }
}
