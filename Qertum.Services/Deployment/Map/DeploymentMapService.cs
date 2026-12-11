using System.Net;
using Microsoft.EntityFrameworkCore;
using Qertum.Services.Deployment.Geolocation;
using Qertum.Services.Deployment.Sites;

namespace Qertum.Services.Deployment.Map;

/// <summary>Filters of <c>GET /v1/deployment-map</c>; null means any.</summary>
/// <param name="IssuerId">Only certificates of this issuer.</param>
/// <param name="Template">Only this certificate type (template key, case ignored).</param>
/// <param name="OwnerTeam">Only this owner team (case ignored).</param>
/// <param name="State">Only certificates in this state at a point.</param>
public sealed record DeploymentMapFilter(IssuerId? IssuerId, string? Template, string? OwnerTeam, DeploymentMapState? State);

/// <summary>Builds the deployment map from observations and probe targets on every read; stores nothing.</summary>
public sealed class DeploymentMapService(CertificateRequestDbContext db, IGeoLocator geoLocator, TimeProvider? timeProvider = null)
{
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

    /// <summary>The map for the filter.</summary>
    public async Task<DeploymentMap> BuildAsync(DeploymentMapFilter filter, CancellationToken ct = default)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        // Projected: never a key column.
        var certificates = (await db.CertificateRequests.AsNoTracking()
                .Where(r => r.Status == CertificateRequestStatus.Issued && (r.ValidTo == null || r.ValidTo > now))
                .Select(r => new { r.Id, r.CommonName, r.IssuerId, r.Type, r.Metadata.OwnerTeam })
                .ToListAsync(ct))
            .Where(r => filter.IssuerId is not { } issuer || r.IssuerId == issuer)
            .Where(r => filter.Template is not { } t || string.Equals(r.Type, t, StringComparison.OrdinalIgnoreCase))
            .Where(r => filter.OwnerTeam is not { } team || string.Equals(r.OwnerTeam?.Trim(), team.Trim(), StringComparison.OrdinalIgnoreCase))
            .ToDictionary(r => r.Id, r => r.CommonName);

        // Every address a certificate was seen at or probed on, with the probe states found there.
        var addresses = new Dictionary<(CertificateRequestId Id, string Address), List<ProbeState>>();
        void Add(CertificateRequestId id, string? text, ProbeState? state)
        {
            if (!certificates.ContainsKey(id) || text is null || !IPAddress.TryParse(text, out var parsed)) return;
            var key = (id, Normalize(parsed).ToString());
            if (!addresses.TryGetValue(key, out var states)) addresses[key] = states = [];
            if (state is { } s) states.Add(s);
        }
        foreach (var o in await db.DeploymentObservations.AsNoTracking().Where(o => o.Address != null)
                     .Select(o => new { o.CertificateRequestId, o.Address }).ToListAsync(ct))
            Add(o.CertificateRequestId, o.Address, null);
        foreach (var t in await db.ProbeTargets.AsNoTracking().Where(t => t.Address != null && t.State != ProbeState.NotAllowed)
                     .Select(t => new { t.CertificateRequestId, t.Address, t.State }).ToListAsync(ct))
            Add(t.CertificateRequestId, t.Address, t.State);

        var sites = await SiteService.LoadMatcherAsync(db, ct);
        var points = new Dictionary<string, (ObservationLocation Location, Dictionary<CertificateRequestId, DeploymentMapState> States)>();
        var withAddress = new HashSet<CertificateRequestId>();
        var located = new HashSet<CertificateRequestId>();
        foreach (var ((id, text), probeStates) in addresses)
        {
            withAddress.Add(id);
            var address = IPAddress.Parse(text);
            if (LocationPlacement.Place(address, sites.Match(address), geoLocator) is not { } location) continue;
            located.Add(id);
            var key = location.Source == LocationSource.Site
                ? "site:" + location.Name
                : FormattableString.Invariant($"geo:{location.CountryCode}|{location.City}|{location.Latitude}|{location.Longitude}");
            if (!points.TryGetValue(key, out var point)) points[key] = point = (location, []);
            var state = StateOf(probeStates);
            point.States[id] = point.States.TryGetValue(id, out var before) && before > state ? before : state;
        }

        var result = points.Values
            .Select(p => p.States.Where(s => filter.State is not { } wanted || s.Value == wanted).ToList() is var kept && kept.Count > 0
                ? new DeploymentMapPoint(p.Location, kept.Count, kept.Max(s => s.Value),
                    kept.Count(s => s.Value == DeploymentMapState.Current), kept.Count(s => s.Value == DeploymentMapState.Stale),
                    kept.Count(s => s.Value == DeploymentMapState.Unreachable), kept.Count(s => s.Value == DeploymentMapState.Observed),
                    [.. kept.OrderByDescending(s => s.Value).ThenBy(s => certificates[s.Key], StringComparer.OrdinalIgnoreCase)
                        .Take(DeploymentMap.MaxCertificatesPerPoint)
                        .Select(s => new DeploymentMapCertificate(s.Key, certificates[s.Key], s.Value))])
                : null)
            .OfType<DeploymentMapPoint>()
            .OrderByDescending(p => p.CertificateCount).ThenBy(p => p.Location.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var unlocated = filter.State is null ? withAddress.Count(id => !located.Contains(id)) : 0;
        return new DeploymentMap(result, unlocated, geoLocator.Info);
    }

    /// <summary>The worst over one address's probe results; never probed is <see cref="DeploymentMapState.Observed"/>.</summary>
    private static DeploymentMapState StateOf(List<ProbeState> states) =>
        states.Count == 0 ? DeploymentMapState.Observed : states.Max(s => s switch
        {
            ProbeState.Current => DeploymentMapState.Current,
            ProbeState.Unreachable => DeploymentMapState.Unreachable,
            _ => DeploymentMapState.Stale // Stale or Other: this certificate is not what is served there
        });

    private static IPAddress Normalize(IPAddress a) => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;
}
