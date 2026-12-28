using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Qertum.Services;
using Qertum.Services.BackgroundJobs;
using Qertum.Services.Lifecycle;

namespace Qertum.QueueConsumer;

/// <summary>
/// Runs <see cref="WellKnownJobTypes.LifecycleEventRetention"/>: deletes diagnostic rows after
/// <c>LifecycleEvents:DiagnosticRetentionDays</c> and audit rows once the audit files they copy have
/// been rolled away, and deployment observations not seen for <c>DeploymentTracking:ObservationRetentionDays</c>. Runs in the queue consumer only, so instances of the other hosts do not race it.
/// </summary>
internal sealed class LifecycleEventRetentionJobHandler(
    CertificateRequestDbContext db,
    IOptions<LifecycleEventsOptions> options,
    IOptions<AuditLogOptions> auditOptions,
    IOptions<DeploymentTrackingOptions> trackingOptions,
    TimeProvider time,
    ILogger<LifecycleEventRetentionJobHandler> logger) : IBackgroundJobHandler
{
    public const string ConcurrencyKey = "lifecycle-event-retention";
    public const string RequestedBy = "lifecycle-event-retention-scheduler";

    /// <summary>Same schedule as the timer it replaced: at start, then daily.</summary>
    public static readonly IntervalJob Schedule = new(
        WellKnownJobTypes.LifecycleEventRetention, ConcurrencyKey, RequestedBy,
        InitialDelay: TimeSpan.Zero, Interval: TimeSpan.FromDays(1));

    public string JobType => WellKnownJobTypes.LifecycleEventRetention;

    public async Task<string?> HandleAsync(BackgroundJob job, CancellationToken cancellationToken)
    {
        var (diagnostic, audit, observations, probes) = await SweepAsync(cancellationToken);
        return $"diagnostic={diagnostic}, audit={audit}, observations={observations}, probes={probes}";
    }

    internal async Task<(int Diagnostic, int Audit, int Observations, int Probes)> SweepAsync(CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;

        var diagnosticCutoff = now.AddDays(-options.Value.DiagnosticRetentionDays);
        var diagnostic = await db.LifecycleEvents
            .Where(e => e.Kind == LifecycleEventKinds.Diagnostic && e.OccurredAtUtc < diagnosticCutoff)
            .ExecuteDeleteAsync(ct);

        var audit = 0;
        if (AuditRetention.WindowFor(auditOptions.Value) is { } window)
        {
            var auditCutoff = now - window;
            audit = await db.LifecycleEvents
                .Where(e => e.Kind == LifecycleEventKinds.Audit && e.OccurredAtUtc < auditCutoff)
                .ExecuteDeleteAsync(ct);
        }

        // A row at exactly the cutoff stays: only sightings strictly older go.
        var observationCutoff = now.AddDays(-trackingOptions.Value.ObservationRetentionDays);
        var observations = await db.DeploymentObservations
            .Where(o => o.LastSeenUtc < observationCutoff)
            .ExecuteDeleteAsync(ct);
        observations += await db.DeploymentAgents.Where(a => a.LastReportUtc < observationCutoff).ExecuteDeleteAsync(ct);
        observations += await db.DeploymentReports.Where(r => r.LastSeenUtc < observationCutoff).ExecuteDeleteAsync(ct);

        // Endpoint probe rows hold server names and addresses: same window. A target not checked within it goes with
        // its whole history; other history rows go one by one.
        var staleTargets = db.ProbeTargets.Where(t => t.LastCheckedUtc < observationCutoff).Select(t => t.Id);
        var probes = await db.ProbeStateChanges
            .Where(c => c.AtUtc < observationCutoff || staleTargets.Contains(c.ProbeTargetId))
            .ExecuteDeleteAsync(ct);
        probes += await db.ProbeTargets.Where(t => t.LastCheckedUtc < observationCutoff).ExecuteDeleteAsync(ct);

        if (diagnostic + audit + observations + probes > 0)
            logger.LogInformation(
                "Lifecycle event retention removed {Diagnostic} diagnostic and {Audit} audit rows, {Observations} deployment observations and {Probes} probe rows.",
                diagnostic, audit, observations, probes);
        return (diagnostic, audit, observations, probes);
    }
}
