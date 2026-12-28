using System.Globalization;
using System.Net;
using Microsoft.EntityFrameworkCore;

namespace Qertum.Services.Deployment;

/// <summary>
/// What counts as "deployed": a probe saw the certificate served, or an installation agent reported it. Issuance
/// addresses (ACME validation, EST peer) and downloads are not deployment. The one definition for events, the
/// <see cref="NoticeKind.RenewalNotDeployed"/> notice and the dashboard.
/// </summary>
public static class DeploymentEvidence
{
    /// <summary>True for the sources that show a deployment.</summary>
    public static bool IsEvidence(DeploymentObservationSource source) =>
        source is DeploymentObservationSource.Probe or DeploymentObservationSource.Acknowledgement;

    /// <summary>The evidence rows.</summary>
    public static IQueryable<DeploymentObservation> Rows(CertificateRequestDbContext db) =>
        db.DeploymentObservations.Where(o =>
            o.Source == DeploymentObservationSource.Probe || o.Source == DeploymentObservationSource.Acknowledgement);
}

/// <summary>
/// Records deployment evidence and raises its lifecycle events (audit entries on the request's timeline):
/// <c>DeploymentFirstSeen</c> for the request's first evidence, <c>DeploymentLocationChanged</c> for evidence at an
/// address where it had none, and <c>StaleCertificateServed</c> when a probed name serves an older certificate.
/// The detail names the name and, for an address inside a site, the site; never the address (personal data for a device).
/// </summary>
public sealed class DeploymentEvents(CertificateRequestDbContext db, IDeploymentObservationRecorder recorder, IAuditLogService auditLog)
{
    /// <summary>The audit actor: these events are observed by the system, not done by a person.</summary>
    public const string Actor = "deployment-tracker";

    /// <summary>
    /// Records <paramref name="source"/> evidence through the recorder and raises first seen or location changed
    /// when this is the first evidence, or the first at this address. A repeat sighting raises nothing.
    /// <paramref name="seenAtUtc"/> is for a report delivered late; null means now.
    /// </summary>
    public async Task RecordEvidenceAsync(CertificateRequestId id, DeploymentObservationSource source, IPAddress address,
        string name, CancellationToken ct = default, DateTime? seenAtUtc = null)
    {
        if (!DeploymentEvidence.IsEvidence(source))
            throw new ArgumentException("Only probe and acknowledgement sightings are deployment evidence.", nameof(source));

        var text = DeploymentObservationRecorder.Normalize(address);
        var evidence = DeploymentEvidence.Rows(db).AsNoTracking().Where(o => o.CertificateRequestId == id);
        var hadAny = await evidence.AnyAsync(ct);
        var hadAddress = hadAny && await evidence.AnyAsync(o => o.Address == text, ct);

        await recorder.RecordAsync(id, source, address, name, ct, seenAtUtc);
        if (hadAddress) return;

        var site = (await Sites.SiteService.LoadMatcherAsync(db, ct)).Match(address);
        var how = source == DeploymentObservationSource.Probe ? "probe" : "reported";
        var detail = site is null ? $"{name} ({how})" : $"{name} ({how}, site {site.Site.Name})";
        await AuditAsync(hadAny ? "DeploymentLocationChanged" : "DeploymentFirstSeen", id, detail, ct);
    }

    /// <summary>Audits that <paramref name="name"/> on <paramref name="port"/> serves an older Qertum certificate.</summary>
    public Task StaleServedAsync(CertificateRequestId id, string name, int port, CancellationToken ct = default) =>
        AuditAsync("StaleCertificateServed", id,
            string.Create(CultureInfo.InvariantCulture, $"{name}:{port} serves an older certificate"), ct);

    private async Task AuditAsync(string action, CertificateRequestId id, string detail, CancellationToken ct)
    {
        var commonName = await db.CertificateRequests.AsNoTracking().Where(r => r.Id == id)
            .Select(r => r.CommonName).FirstOrDefaultAsync(ct);
        await auditLog.LogAsync(action, Actor, (Guid)id, commonName, detail, ct);
    }
}
