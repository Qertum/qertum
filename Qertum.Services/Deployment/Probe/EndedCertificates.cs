using Microsoft.EntityFrameworkCore;

namespace Qertum.Services.Deployment.Probe;

/// <summary>
/// Certificates that ended (revoked, or expired) and may still be served: which ones the endpoint probe keeps looking
/// for, and which ones it still finds. The one definition for the scheduler, the runner, the report and the
/// <see cref="NoticeKind.InvalidStillServed"/> notice.
/// </summary>
public static class EndedCertificates
{
    /// <summary>Days after its end during which a certificate is still probed.</summary>
    public const int FollowUpDays = 30;

    /// <summary>When <paramref name="request"/> ended: its revocation, or its expiry when it was never revoked; null while it is good.</summary>
    public static DateTime? EndedAt(CertificateRequest request, DateTime nowUtc) => request.Status switch
    {
        CertificateRequestStatus.Revoked => request.RevokedAtUtc,
        CertificateRequestStatus.Issued when request.ValidTo <= nowUtc => request.ValidTo,
        _ => null
    };

    /// <summary>True while <paramref name="request"/> ended less than <see cref="FollowUpDays"/> ago.</summary>
    public static bool IsFollowedUp(CertificateRequest request, DateTime nowUtc) =>
        EndedAt(request, nowUtc) is { } ended && ended > nowUtc.AddDays(-FollowUpDays);

    /// <summary><see cref="IsFollowedUp"/> as a query, without the certificates set to never probe.</summary>
    public static IQueryable<CertificateRequest> FollowedUp(CertificateRequestDbContext db, DateTime nowUtc)
    {
        var since = nowUtc.AddDays(-FollowUpDays);
        return db.CertificateRequests.AsNoTracking().Where(r => !r.ProbeExcluded
            && (r.Status == CertificateRequestStatus.Revoked && r.RevokedAtUtc > since
                || r.Status == CertificateRequestStatus.Issued && r.ValidTo <= nowUtc && r.ValidTo > since));
    }

    /// <summary>
    /// The followed-up certificates an endpoint served when it was last probed, counting only probes made after the
    /// certificate ended. Whether probing is switched on is the caller's check.
    /// </summary>
    public static IQueryable<CertificateRequest> StillServed(CertificateRequestDbContext db, DateTime nowUtc) =>
        FollowedUp(db, nowUtc).Where(r => db.ProbeTargets.Any(t => t.CertificateRequestId == r.Id && t.State == ProbeState.Current
            && t.LastCheckedUtc >= (r.Status == CertificateRequestStatus.Revoked ? r.RevokedAtUtc : r.ValidTo)));

    /// <summary>
    /// Every name the probe has looked at for any certificate. An ended certificate is probed at these names only, so
    /// following it up never reaches a name that was not probed before.
    /// </summary>
    public static async Task<IReadOnlySet<string>> ProbedNamesAsync(CertificateRequestDbContext db, CancellationToken ct = default) =>
        (await db.ProbeTargets.AsNoTracking().Where(t => t.State != ProbeState.NotAllowed).Select(t => t.Name).Distinct().ToListAsync(ct))
        .ToHashSet(StringComparer.Ordinal);
}
