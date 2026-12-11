using System.Text.Json.Serialization;

namespace Qertum.Services;

/// <summary>What is known about a certificate at a place, worst first in severity: <see cref="Stale"/>.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<DeploymentMapState>))]
public enum DeploymentMapState
{
    /// <summary>Seen there (validation, enrollment, report), never probed.</summary>
    Observed,
    /// <summary>A probe found the certificate served there.</summary>
    Current,
    /// <summary>A probe could not read a certificate there.</summary>
    Unreachable,
    /// <summary>A probe found an older or another certificate served there: the certificate is not deployed.</summary>
    Stale
}

/// <summary>A certificate at a map point.</summary>
/// <param name="Id">The certificate request.</param>
/// <param name="CommonName">Its common name.</param>
/// <param name="State">The worst state over its addresses at the point.</param>
public sealed record DeploymentMapCertificate(CertificateRequestId Id, string CommonName, DeploymentMapState State);

/// <summary>One place on the map: a site, or a geolocated city.</summary>
/// <param name="Location">Where it is (site first, then geolocation).</param>
/// <param name="CertificateCount">Certificates at the point.</param>
/// <param name="State">The worst state of its certificates.</param>
/// <param name="Current">Certificates found served there.</param>
/// <param name="Stale">Certificates where an older or another certificate is served.</param>
/// <param name="Unreachable">Certificates whose endpoint there could not be read.</param>
/// <param name="Observed">Certificates seen there and never probed.</param>
/// <param name="Certificates">At most <see cref="DeploymentMap.MaxCertificatesPerPoint"/> of them, worst state first.</param>
public sealed record DeploymentMapPoint(
    ObservationLocation Location, int CertificateCount, DeploymentMapState State,
    int Current, int Stale, int Unreachable, int Observed, IReadOnlyList<DeploymentMapCertificate> Certificates);

/// <summary>Where issued, unexpired certificates are deployed (<c>GET /v1/deployment-map</c>).</summary>
/// <param name="Points">Places, most certificates first.</param>
/// <param name="UnlocatedCertificates">Certificates with an address that neither a site nor geolocation places.</param>
/// <param name="Geolocation">The geolocation database, for its attribution and date.</param>
public sealed record DeploymentMap(IReadOnlyList<DeploymentMapPoint> Points, int UnlocatedCertificates, GeolocationInfo Geolocation)
{
    /// <summary>The most certificates a point lists; <see cref="DeploymentMapPoint.CertificateCount"/> has them all.</summary>
    public const int MaxCertificatesPerPoint = 100;
}
