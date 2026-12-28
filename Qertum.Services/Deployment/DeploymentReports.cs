using System.Net;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Qertum.Services.Deployment.Probe;

namespace Qertum.Services.Deployment;

/// <summary>
/// Takes an agent's report of a certificate in use, by fingerprint. The caller needs <c>deployments.report</c> only, no
/// ownership, so the answer is limited to the state of the certificate it named (<see cref="DeploymentReportState"/>).
/// </summary>
public sealed class DeploymentReports(CertificateRequestDbContext db, DeploymentEvents events, IAuditLogService auditLog, TimeProvider? timeProvider = null)
{
    /// <summary>Most targets kept per reporter; the ones seen longest ago go first.</summary>
    public const int MaxPerReporter = 1000;

    private const int SqliteConstraint = 19;
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

    /// <summary>
    /// Stores the report and says what Qertum knows about the certificate. A report whose certificate changed (or the
    /// first for the target) is audited <c>DeploymentReported</c>; a repeat only moves the last-seen time.
    /// </summary>
    /// <param name="body">A body that passed <see cref="DeploymentReportValidator"/>.</param>
    /// <param name="subject">The caller's token subject.</param>
    /// <param name="performedBy">The caller's mapped name, for the audit entry.</param>
    /// <param name="ct">Cancellation.</param>
    public async Task<DeploymentReportState> ReportAsync(DeploymentReportRequest body, string subject, string performedBy, CancellationToken ct = default)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        // An agent's clock may run ahead: never store a sighting in the future.
        var seen = body.SeenAtUtc?.ToUniversalTime() is { } at && at < now ? at : now;
        var fingerprint = DeploymentAcknowledgements.NormalizeFingerprint(body.Fingerprint)!;
        var name = CertificateMatchData.NormalizeName(body.Name!);
        var address = IPAddress.Parse(body.Address!);

        var known = await db.CertificateRequests.AsNoTracking()
            .Where(r => r.LeafSha256 == fingerprint || r.PqcLeafSha256 == fingerprint)
            .Select(r => new { r.Id, r.CommonName, r.Status })
            .FirstOrDefaultAsync(ct);
        var state = known is null ? DeploymentReportState.Unknown
            : await IsReplacedAsync(known.Id, now, ct) ? DeploymentReportState.RenewalAvailable : DeploymentReportState.Current;

        var row = new DeploymentReport
        {
            ReporterSubject = subject, Name = name, Address = DeploymentObservationRecorder.Normalize(address), Port = body.Port ?? 0,
            Fingerprint = fingerprint, CertificateRequestId = known?.Id, State = state,
            CertificateNames = known is null ? string.Join('\n', body.CertificateNames ?? []) : "", SinceUtc = seen, LastSeenUtc = seen
        };
        var changed = await StoreAsync(row, ct);

        if (known is not null)
            await events.RecordEvidenceAsync(known.Id, DeploymentObservationSource.Acknowledgement, address, name, ct, seen);
        if (changed)
        {
            // The address stays out of the audit text: for a device it is personal data, and the row holds it.
            var what = known switch
            {
                null => $"a certificate Qertum did not issue (SHA-256 {fingerprint})",
                { Status: CertificateRequestStatus.Revoked } => "a revoked certificate",
                _ when state == DeploymentReportState.RenewalAvailable => "a certificate that has a newer replacement",
                _ => "the current certificate"
            };
            await auditLog.LogAsync("DeploymentReported", performedBy, known is null ? null : (Guid)known.Id, known?.CommonName,
                $"{name} uses {what}", ct);
        }
        return state;
    }

    /// <summary>True when the certificate at the target is new there. A report older than what is stored changes nothing.</summary>
    private async Task<bool> StoreAsync(DeploymentReport row, CancellationToken ct)
    {
        for (var attempt = 0; ; attempt++)
        {
            var stored = await db.DeploymentReports.SingleOrDefaultAsync(r => r.ReporterSubject == row.ReporterSubject
                && r.Name == row.Name && r.Address == row.Address && r.Port == row.Port, ct);
            var changed = stored is null || stored.Fingerprint != row.Fingerprint;
            if (stored is null)
            {
                db.DeploymentReports.Add(row);
            }
            else
            {
                if (row.LastSeenUtc < stored.LastSeenUtc) return false;
                if (changed) stored.SinceUtc = row.SinceUtc;
                stored.Fingerprint = row.Fingerprint;
                stored.CertificateRequestId = row.CertificateRequestId;
                stored.State = row.State;
                stored.CertificateNames = row.CertificateNames;
                stored.LastSeenUtc = row.LastSeenUtc;
            }

            try
            {
                await db.SaveChangesAsync(ct);
            }
            catch (DbUpdateException ex) when (attempt == 0 && ex.InnerException is SqliteException { SqliteErrorCode: SqliteConstraint })
            {
                // Another request inserted the same target first: this report becomes an update of it.
                db.Entry(row).State = EntityState.Detached;
                continue;
            }

            if (stored is null)
                await db.DeploymentReports.Where(r => r.ReporterSubject == row.ReporterSubject)
                    .OrderByDescending(r => r.LastSeenUtc).ThenBy(r => r.Id).Skip(MaxPerReporter).ExecuteDeleteAsync(ct);
            return changed;
        }
    }

    /// <summary>
    /// True when an issued, unexpired renewal of the certificate exists, directly or through a later renewal. A repeat
    /// ACME order and an EST re-enrollment are linked the same way.
    /// </summary>
    private async Task<bool> IsReplacedAsync(CertificateRequestId id, DateTime now, CancellationToken ct)
    {
        var seen = new HashSet<CertificateRequestId> { id };
        List<CertificateRequestId?> parents = [id];
        while (parents.Count > 0)
        {
            var renewals = await db.CertificateRequests.AsNoTracking().Where(r => parents.Contains(r.RenewedFromId))
                .Select(r => new { r.Id, r.Status, r.ValidTo }).ToListAsync(ct);
            if (renewals.Any(r => r.Status == CertificateRequestStatus.Issued && r.ValidTo > now)) return true;
            parents = [.. renewals.Where(r => seen.Add(r.Id)).Select(r => (CertificateRequestId?)r.Id)];
        }
        return false;
    }
}
