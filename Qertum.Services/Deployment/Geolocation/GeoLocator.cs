using System.Net;
using MaxMind.Db;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Qertum.Services.Deployment.Probe;

namespace Qertum.Services.Deployment.Geolocation;

/// <summary>Places public addresses with the embedded geolocation database. No address ever leaves the process.</summary>
public interface IGeoLocator
{
    /// <summary>Whether a database is loaded, and its build date and attribution.</summary>
    GeolocationInfo Info { get; }

    /// <summary>The place of a public address, or null: private or special address, not in the database, or no database.</summary>
    GeoLocation? Locate(IPAddress address);
}

/// <summary>
/// <see cref="IGeoLocator"/> over a MaxMind DB file (DB-IP Lite city), memory-mapped so several processes share the
/// page cache. Opened on first use; a missing or unreadable file means off, logged once, never an exception.
/// </summary>
public sealed class GeoLocator : IGeoLocator, IDisposable
{
    /// <summary>The data set name.</summary>
    public const string SourceName = "DB-IP Lite (city)";

    /// <summary>The attribution CC BY 4.0 requires for DB-IP data.</summary>
    public const string Attribution = "IP Geolocation by DB-IP (https://db-ip.com), licensed under CC BY 4.0.";

    /// <summary>The data licence.</summary>
    public const string LicenseUrl = "https://creativecommons.org/licenses/by/4.0/";

    private readonly Lazy<Reader?> reader;

    /// <summary>Creates the locator; nothing is opened until first use.</summary>
    public GeoLocator(IOptions<GeolocationOptions> options, ILogger<GeoLocator> logger)
    {
        var path = options.Value.DatabasePath;
        reader = new Lazy<Reader?>(() => Open(path, logger), LazyThreadSafetyMode.ExecutionAndPublication);
    }

    /// <inheritdoc />
    public GeolocationInfo Info => reader.Value is { } r
        ? new GeolocationInfo(true, SourceName, DateTime.SpecifyKind(r.Metadata.BuildDate, DateTimeKind.Utc), Attribution, LicenseUrl)
        : new GeolocationInfo(false, SourceName, null, Attribution, LicenseUrl);

    /// <inheritdoc />
    public GeoLocation? Locate(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (reader.Value is not { } r || !DestinationAddressRules.IsPublicUnicast(address))
            return null;
        Dictionary<string, object>? record;
        try
        {
            record = r.Find<Dictionary<string, object>>(DestinationAddressRules.Normalize(address));
        }
        catch (InvalidDatabaseException)
        {
            return null;
        }
        if (record is null || Map(record, "location") is not { } location
            || Number(location, "latitude") is not { } latitude || Number(location, "longitude") is not { } longitude)
            return null;
        var country = Map(record, "country");
        return new GeoLocation(
            country is null ? null : Text(country, "iso_code"),
            country is null ? null : EnglishName(country),
            Map(record, "city") is { } city ? EnglishName(city) : null,
            latitude, longitude);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (reader.IsValueCreated) reader.Value?.Dispose();
    }

    private static Reader? Open(string path, ILogger logger)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            logger.LogInformation("Geolocation is off: no database path is configured.");
            return null;
        }
        if (!File.Exists(path))
        {
            logger.LogWarning("Geolocation is off: the database file {Path} does not exist.", path);
            return null;
        }
        try
        {
            return new Reader(path, FileAccessMode.MemoryMapped);
        }
        catch (Exception ex) when (ex is InvalidDatabaseException or IOException or UnauthorizedAccessException)
        {
            logger.LogWarning("Geolocation is off: the database file {Path} cannot be read ({Error}).", path, ex.GetType().Name);
            return null;
        }
    }

    private static Dictionary<string, object>? Map(Dictionary<string, object> parent, string key) =>
        parent.TryGetValue(key, out var value) ? value as Dictionary<string, object> : null;

    private static string? Text(Dictionary<string, object> parent, string key) =>
        parent.TryGetValue(key, out var value) ? value as string : null;

    private static double? Number(Dictionary<string, object> parent, string key) =>
        parent.TryGetValue(key, out var value) && value is double d ? d : null;

    private static string? EnglishName(Dictionary<string, object> entity) => Map(entity, "names") is { } names ? Text(names, "en") : null;
}
