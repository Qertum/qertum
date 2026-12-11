using System.Text.Json.Serialization;

namespace Qertum.Services;

/// <summary>Where the embedded geolocation database places a public address.</summary>
/// <param name="CountryCode">ISO 3166-1 alpha-2 code, or null.</param>
/// <param name="Country">Country name (English), or null.</param>
/// <param name="City">City name (English), or null; approximate.</param>
/// <param name="Latitude">Latitude in degrees.</param>
/// <param name="Longitude">Longitude in degrees.</param>
public sealed record GeoLocation(string? CountryCode, string? Country, string? City, double Latitude, double Longitude);

/// <summary>The embedded geolocation database as <c>GET /v1/geolocation</c> reports it.</summary>
/// <param name="Available">Whether a database is loaded; false means no address is geolocated.</param>
/// <param name="Source">The data set, such as <c>DB-IP Lite (city)</c>.</param>
/// <param name="DatabaseBuildDateUtc">When the data was built, or null without a database.</param>
/// <param name="Attribution">The attribution the licence requires, to show next to located places.</param>
/// <param name="LicenseUrl">The data licence (CC BY 4.0).</param>
public sealed record GeolocationInfo(bool Available, string Source, DateTime? DatabaseBuildDateUtc, string Attribution, string LicenseUrl);

/// <summary>What placed an observed address.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<LocationSource>))]
public enum LocationSource
{
    /// <summary>An operator-defined site whose range holds the address; wins over geolocation.</summary>
    Site,

    /// <summary>The embedded IP geolocation database (public addresses only).</summary>
    Geolocation
}

/// <summary>Where an observed address is placed, for the map.</summary>
/// <param name="Source">Site or geolocation.</param>
/// <param name="Name">The site name, or the city (else the country) for geolocation.</param>
/// <param name="CountryCode">ISO country code for geolocation; null for a site.</param>
/// <param name="City">City for geolocation; null for a site.</param>
/// <param name="Latitude">Latitude in degrees.</param>
/// <param name="Longitude">Longitude in degrees.</param>
public sealed record ObservationLocation(LocationSource Source, string? Name, string? CountryCode, string? City, double Latitude, double Longitude);
