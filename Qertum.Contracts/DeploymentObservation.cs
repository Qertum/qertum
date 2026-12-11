using System.Text.Json.Serialization;

namespace Qertum.Services;

/// <summary>Where a deployment observation came from.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<DeploymentObservationSource>))]
public enum DeploymentObservationSource
{
    /// <summary>The address an ACME http-01 validation connected to, after the address policy.</summary>
    AcmeValidation,

    /// <summary>The TCP peer of an EST enrollment: the device or its NAT.</summary>
    EstPeer,

    /// <summary>The certificate was downloaded through REST or the web UI. Never carries an address.</summary>
    Retrieved,

    /// <summary>The endpoint probe found this certificate served at the address, for the name in the identifier.</summary>
    Probe,

    /// <summary>
    /// Reported by the deployment target through an authenticated acknowledgement (name and address it serves);
    /// never independently observed.
    /// </summary>
    Acknowledgement
}

/// <summary>
/// One place a certificate was seen: an address observed while issuing it, or the fact that it was retrieved.
/// One row per request, source and address; a later sighting moves <see cref="LastSeenUtc"/>.
/// </summary>
public sealed class DeploymentObservation
{
    /// <summary>Longest stored address (an IPv6 address in text form).</summary>
    public const int MaxAddressLength = 45;

    /// <summary>Longest stored identifier (a DNS name).</summary>
    public const int MaxIdentifierLength = 253;

    /// <summary>Row identifier.</summary>
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>The certificate request the observation belongs to.</summary>
    public CertificateRequestId CertificateRequestId { get; set; }

    /// <summary>Where the observation came from.</summary>
    public DeploymentObservationSource Source { get; set; }

    /// <summary>The observed IP address; IPv4-mapped IPv6 is stored as IPv4. Null for <see cref="DeploymentObservationSource.Retrieved"/>.</summary>
    public string? Address { get; set; }

    /// <summary>The DNS name an ACME validation proved, a probe looked up, or an acknowledgement reported; null otherwise.</summary>
    public string? Identifier { get; set; }

    /// <summary>First sighting (UTC).</summary>
    public DateTime FirstSeenUtc { get; set; }

    /// <summary>Latest sighting (UTC); the retention sweep counts from here.</summary>
    public DateTime LastSeenUtc { get; set; }
}

/// <summary>A deployment observation as the API returns it.</summary>
/// <param name="Source">Where the observation came from.</param>
/// <param name="Address">The observed IP address, or null for a retrieval.</param>
/// <param name="Identifier">The DNS name an ACME validation proved, or null.</param>
/// <param name="FirstSeenUtc">First sighting (UTC).</param>
/// <param name="LastSeenUtc">Latest sighting (UTC).</param>
/// <param name="Reported">True when the target reported the installation itself (<see cref="DeploymentObservationSource.Acknowledgement"/>);
/// false for what Qertum observed.</param>
/// <param name="Site">The site whose range holds the address (most specific prefix), or null: unlocated, or no address.</param>
/// <param name="Location">Where the address is placed: the site when one holds it, else the embedded geolocation database
/// for a public address; null when neither places it (unlocated) or there is no address.</param>
public sealed record DeploymentObservationInfo(
    DeploymentObservationSource Source, string? Address, string? Identifier, DateTime FirstSeenUtc, DateTime LastSeenUtc,
    bool Reported, SiteRef? Site, ObservationLocation? Location);
