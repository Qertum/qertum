namespace Qertum.Services.Deployment.Geolocation;

/// <summary>Configuration section <c>Geolocation</c> (ApiService).</summary>
public sealed class GeolocationOptions
{
    /// <summary>The section name.</summary>
    public const string SectionName = "Geolocation";

    /// <summary>
    /// Path of the DB-IP Lite city MMDB file. Empty (the default outside the images) or a missing or unreadable file
    /// turns geolocation off; it never stops the service.
    /// </summary>
    public string DatabasePath { get; set; } = string.Empty;
}
