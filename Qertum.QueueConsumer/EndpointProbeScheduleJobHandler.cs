using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Qertum.Services;
using Qertum.Services.BackgroundJobs;
using Qertum.Services.Deployment.Probe;

namespace Qertum.QueueConsumer;

/// <summary>
/// Runs <see cref="WellKnownJobTypes.EndpointProbeSchedule"/>: while probing is on, queues one
/// <see cref="WellKnownJobTypes.EndpointProbe"/> job (key <c>endpoint-probe:{id}</c>) per certificate that is due: the
/// newest issued request of its renewal chain, eligible, never probed or last probed more than <c>IntervalHours</c> ago;
/// and per revoked or expired one that is still followed up (<see cref="EndedCertificates"/>).
/// </summary>
internal sealed class EndpointProbeScheduleJobHandler(
    CertificateRequestDbContext db,
    IBackgroundJobQueue queue,
    IOptions<EndpointProbeOptions> options,
    TimeProvider timeProvider) : IBackgroundJobHandler
{
    public const string ConcurrencyKey = "endpoint-probe-schedule";
    public const string RequestedBy = "endpoint-probe-scheduler";

    /// <summary>Every <c>CheckIntervalMinutes</c>, first three minutes after start, and only while the admin switch is on.</summary>
    public static IntervalJob Schedule(EndpointProbeOptions options) => new(
        WellKnownJobTypes.EndpointProbeSchedule, ConcurrencyKey, RequestedBy,
        InitialDelay: TimeSpan.FromMinutes(3),
        Interval: TimeSpan.FromMinutes(options.CheckIntervalMinutes),
        // Read-only check: AsNoTracking, so a scheduler tick never creates the settings row.
        IsWanted: async (services, ct) => await services.GetRequiredService<CertificateRequestDbContext>().Settings
            .AsNoTracking().AnyAsync(s => s.ProbeEnabled, ct));

    public string JobType => WellKnownJobTypes.EndpointProbeSchedule;

    public async Task<string?> HandleAsync(BackgroundJob job, CancellationToken cancellationToken)
    {
        if (!await db.Settings.AsNoTracking().AnyAsync(s => s.ProbeEnabled, cancellationToken))
            return "probing is off";

        var now = timeProvider.GetUtcNow().UtcDateTime;
        var dueBefore = now.AddHours(-options.Value.IntervalHours);
        // Newest of its chain: no issued renewal of it exists. Projected: no key column is read.
        var candidates = await db.CertificateRequests.AsNoTracking()
            .Where(r => r.Status == CertificateRequestStatus.Issued && !r.ProbeExcluded && r.ValidTo > now
                        && r.CertificatePem != null && r.CertificatePem != "")
            .Where(r => !db.CertificateRequests.Any(o => o.RenewedFromId == r.Id && o.Status == CertificateRequestStatus.Issued))
            .Where(r => !db.ProbeTargets.Any(t => t.CertificateRequestId == r.Id)
                        // The newest check: a run writes every target it produces at once, so an older row is one
                        // a run cut short by its deadline did not reach, and must not make the request due each tick.
                        || db.ProbeTargets.Where(t => t.CertificateRequestId == r.Id).Max(t => t.LastCheckedUtc) < dueBefore)
            .Select(r => new CertificateRequest
            {
                Id = r.Id, CommonName = r.CommonName, RequestedBy = r.RequestedBy, Status = r.Status,
                CertificatePem = r.CertificatePem, ValidTo = r.ValidTo, ProbeExcluded = r.ProbeExcluded
            })
            .ToListAsync(cancellationToken);

        // Ended certificates that may still be served. One with an issued renewal is looked at until a probe after its end
        // finds it gone: from then on the renewal's own probe covers the same names.
        var ended = await EndedCertificates.FollowedUp(db, now)
            .Where(r => r.CertificatePem != null && r.CertificatePem != "")
            .Where(r => !db.ProbeTargets.Any(t => t.CertificateRequestId == r.Id)
                        || db.ProbeTargets.Where(t => t.CertificateRequestId == r.Id).Max(t => t.LastCheckedUtc) < dueBefore)
            .Where(r => !db.CertificateRequests.Any(o => o.RenewedFromId == r.Id && o.Status == CertificateRequestStatus.Issued)
                        || !db.ProbeTargets.Any(t => t.CertificateRequestId == r.Id
                            && t.LastCheckedUtc >= (r.Status == CertificateRequestStatus.Revoked ? r.RevokedAtUtc : r.ValidTo))
                        || db.ProbeTargets.Any(t => t.CertificateRequestId == r.Id
                            && (t.State == ProbeState.Current || t.State == ProbeState.Unreachable)))
            .Select(r => new CertificateRequest
            {
                Id = r.Id, CommonName = r.CommonName, RequestedBy = r.RequestedBy, Status = r.Status,
                CertificatePem = r.CertificatePem, ValidTo = r.ValidTo, RevokedAtUtc = r.RevokedAtUtc, ProbeExcluded = r.ProbeExcluded
            })
            .ToListAsync(cancellationToken);
        var probedNames = ended.Count == 0 ? null : await EndedCertificates.ProbedNamesAsync(db, cancellationToken);

        var queued = 0;
        foreach (var request in candidates.Concat(ended).Where(r => ProbeEligibility.Evaluate(r, now, probedNames).Probeable))
        {
            var payload = JsonSerializer.Serialize(new Dictionary<string, string> { ["requestId"] = request.Id.Value.ToString() });
            if (await queue.EnqueueAsync(WellKnownJobTypes.EndpointProbe, EndpointProbeJobHandler.KeyFor(request.Id), RequestedBy,
                    "due for an endpoint probe", payload, cancellationToken) is not null)
                queued++;
        }
        return $"queued {queued}";
    }
}
