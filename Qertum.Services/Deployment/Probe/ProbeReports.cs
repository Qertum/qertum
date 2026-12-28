using Microsoft.EntityFrameworkCore;
using Qertum.Services.BackgroundJobs;

namespace Qertum.Services.Deployment.Probe;

/// <summary>Outcome of asking for a probe now.</summary>
public enum ProbeNowOutcome
{
    /// <summary>A probe job was queued.</summary>
    Queued,
    /// <summary>A probe job for the request was already waiting; nothing new.</summary>
    AlreadyQueued,
    /// <summary>Probing is switched off.</summary>
    ProbingOff,
    /// <summary>The certificate is not one the probe looks for.</summary>
    NotProbeable
}

/// <summary>The per-certificate probe surface: report, history, never-probe and probe-now.</summary>
public sealed class ProbeReports(
    CertificateRequestDbContext db,
    IBackgroundJobQueue queue,
    IAuditLogService auditLog,
    TimeProvider? timeProvider = null)
{
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

    /// <summary>History page size.</summary>
    public const int HistoryPageSize = 100;

    /// <summary>The concurrency key of a request's probe job (shared with the scheduler).</summary>
    public static string JobKey(CertificateRequestId id) => $"endpoint-probe:{id.Value}";

    private Task<CertificateRequest?> LoadAsync(CertificateRequestId id, CancellationToken ct) =>
        // Projected: the private-key columns are never read.
        db.CertificateRequests.AsNoTracking().Where(r => r.Id == id)
            .Select(r => new CertificateRequest
            {
                Id = r.Id, CommonName = r.CommonName, RequestedBy = r.RequestedBy, Status = r.Status,
                CertificatePem = r.CertificatePem, ValidFrom = r.ValidFrom, ValidTo = r.ValidTo, RevokedAtUtc = r.RevokedAtUtc,
                ProbeExcluded = r.ProbeExcluded
            }).SingleOrDefaultAsync(ct);

    private async Task<ProbeEligibility.Decision> EvaluateAsync(CertificateRequest request, DateTime now, CancellationToken ct) =>
        ProbeEligibility.Evaluate(request, now,
            EndedCertificates.IsFollowedUp(request, now) ? await EndedCertificates.ProbedNamesAsync(db, ct) : null);

    /// <summary>The report, or null for an unknown request.</summary>
    public async Task<ProbeReport?> GetReportAsync(CertificateRequestId id, CancellationToken ct = default)
    {
        if (await LoadAsync(id, ct) is not { } request) return null;
        var now = clock.GetUtcNow().UtcDateTime;
        var decision = await EvaluateAsync(request, now, ct);
        var enabled = await db.Settings.AsNoTracking().AnyAsync(s => s.ProbeEnabled, ct);
        var targets = await db.ProbeTargets.AsNoTracking().Where(t => t.CertificateRequestId == id)
            .OrderBy(t => t.Name).ThenBy(t => t.Address).ThenBy(t => t.Port)
            .Select(t => new ProbeTargetInfo(t.Name, t.Address, t.Port, t.State, t.UnreachableReason, t.ServedFingerprint,
                t.ChainMatches, t.ServedByQertum, t.StateSinceUtc, t.LastCheckedUtc))
            .ToListAsync(ct);
        return new ProbeReport(decision.Probeable, decision.Reason, request.ProbeExcluded, enabled,
            [.. decision.NotProbeableNames.Select(n => new ProbeNameNote(n, "a wildcard name"))], targets,
            StillServedAfterEnd: enabled && await EndedCertificates.StillServed(db, now).AnyAsync(r => r.Id == id, ct));
    }

    /// <summary>State changes newest first, <see cref="HistoryPageSize"/> per page, or null for an unknown request.</summary>
    public async Task<PagedResult<ProbeStateChangeInfo>?> GetHistoryAsync(CertificateRequestId id, int page, CancellationToken ct = default)
    {
        if (!await db.CertificateRequests.AnyAsync(r => r.Id == id, ct)) return null;
        page = Math.Max(1, page);
        var query = from c in db.ProbeStateChanges.AsNoTracking()
                    join t in db.ProbeTargets.AsNoTracking() on c.ProbeTargetId equals t.Id
                    where t.CertificateRequestId == id
                    select new { c, t };
        var total = await query.CountAsync(ct);
        var items = await query.OrderByDescending(x => x.c.AtUtc)
            .Skip((page - 1) * HistoryPageSize).Take(HistoryPageSize)
            .Select(x => new ProbeStateChangeInfo(x.t.Name, x.t.Address, x.t.Port, x.c.FromState, x.c.ToState, x.c.ServedFingerprint, x.c.AtUtc))
            .ToListAsync(ct);
        return new PagedResult<ProbeStateChangeInfo> { Items = items, TotalCount = total, Page = page, PageSize = HistoryPageSize };
    }

    /// <summary>Sets never-probe; audited <c>ProbeExclusionChanged</c> when it changes. Null for an unknown request.</summary>
    public async Task<ProbeReport?> SetExclusionAsync(CertificateRequestId id, bool excluded, string performedBy, CancellationToken ct = default)
    {
        var row = await db.CertificateRequests.AsNoTracking().Where(r => r.Id == id)
            .Select(r => new { r.ProbeExcluded, r.CommonName }).SingleOrDefaultAsync(ct);
        if (row is null) return null;
        if (row.ProbeExcluded != excluded)
        {
            await db.CertificateRequests.Where(r => r.Id == id)
                .ExecuteUpdateAsync(u => u.SetProperty(r => r.ProbeExcluded, excluded), ct);
            await auditLog.LogAsync("ProbeExclusionChanged", performedBy, (Guid)id, row.CommonName,
                detail: $"never probe: {(row.ProbeExcluded ? "on" : "off")} -> {(excluded ? "on" : "off")}", cancellationToken: ct);
        }
        return await GetReportAsync(id, ct);
    }

    /// <summary>Queues one probe of the request; audited <c>ProbeRequested</c> only when a job was queued.</summary>
    public async Task<(ProbeNowOutcome Outcome, string? Reason)> RequestProbeAsync(CertificateRequestId id, string performedBy, CancellationToken ct = default)
    {
        if (!await db.Settings.AsNoTracking().AnyAsync(s => s.ProbeEnabled, ct))
            return (ProbeNowOutcome.ProbingOff, null);
        var request = await LoadAsync(id, ct) ?? throw new InvalidOperationException("The request was checked to exist by the caller.");
        var decision = await EvaluateAsync(request, clock.GetUtcNow().UtcDateTime, ct);
        if (!decision.Probeable)
            return (ProbeNowOutcome.NotProbeable, decision.Reason);

        var payload = System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, string> { ["requestId"] = id.Value.ToString() });
        var job = await queue.EnqueueAsync(WellKnownJobTypes.EndpointProbe, JobKey(id), performedBy, "probe requested", payload, ct);
        if (job is null) return (ProbeNowOutcome.AlreadyQueued, null);
        await auditLog.LogAsync("ProbeRequested", performedBy, (Guid)id, request.CommonName, cancellationToken: ct);
        return (ProbeNowOutcome.Queued, null);
    }
}
