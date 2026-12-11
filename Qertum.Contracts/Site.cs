using System.ComponentModel.DataAnnotations;

namespace Qertum.Services;

/// <summary>
/// A place operators define for private addresses no geolocation database can locate: an observed address inside one of
/// its ranges is placed at the site.
/// </summary>
public sealed class Site
{
    /// <summary>Longest site name.</summary>
    public const int MaxNameLength = 100;

    /// <summary>Most ranges one site may hold.</summary>
    public const int MaxRanges = 100;

    /// <summary>Row identifier.</summary>
    public SiteId Id { get; set; } = new(Guid.NewGuid());

    /// <summary>Display name, unique ignoring case.</summary>
    [StringLength(MaxNameLength)]
    public string Name { get; set; } = string.Empty;

    /// <summary>Latitude in degrees, −90 to 90.</summary>
    public double Latitude { get; set; }

    /// <summary>Longitude in degrees, −180 to 180.</summary>
    public double Longitude { get; set; }

    /// <summary>Created (UTC).</summary>
    public DateTime CreatedAtUtc { get; set; }

    /// <summary>Last changed (UTC).</summary>
    public DateTime UpdatedAtUtc { get; set; }
}

/// <summary>One network of a <see cref="Site"/>; a network belongs to at most one site.</summary>
public sealed class SiteRange
{
    /// <summary>Longest canonical network text (an IPv6 address and <c>/128</c>).</summary>
    public const int MaxNetworkLength = 43;

    /// <summary>Row identifier.</summary>
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>The site.</summary>
    public SiteId SiteId { get; set; }

    /// <summary>Canonical CIDR text, such as <c>10.1.0.0/16</c>.</summary>
    [StringLength(MaxNetworkLength)]
    public string Network { get; set; } = string.Empty;
}

/// <summary>A site as an observation names it.</summary>
/// <param name="Id">The site.</param>
/// <param name="Name">Its name.</param>
public sealed record SiteRef(SiteId Id, string Name);

/// <summary>A site as the API returns it.</summary>
/// <param name="Id">The site.</param>
/// <param name="Name">Its name.</param>
/// <param name="Latitude">Latitude in degrees.</param>
/// <param name="Longitude">Longitude in degrees.</param>
/// <param name="Ranges">Its networks in canonical CIDR text, sorted.</param>
/// <param name="CreatedAtUtc">Created (UTC).</param>
/// <param name="UpdatedAtUtc">Last changed (UTC).</param>
public sealed record SiteInfo(SiteId Id, string Name, double Latitude, double Longitude, IReadOnlyList<string> Ranges,
    DateTime CreatedAtUtc, DateTime UpdatedAtUtc);

/// <summary>Body of <c>POST /v1/sites</c> and <c>PUT /v1/sites/{id}</c>; a PUT replaces the whole site.</summary>
/// <param name="Name">Display name, 1–100 characters, unique ignoring case.</param>
/// <param name="Latitude">Latitude in degrees, −90 to 90.</param>
/// <param name="Longitude">Longitude in degrees, −180 to 180.</param>
/// <param name="Ranges">1–100 networks in CIDR notation (a bare address is one host), none held by another site.</param>
public sealed record SaveSiteRequest(string? Name, double? Latitude, double? Longitude, IReadOnlyList<string>? Ranges);
