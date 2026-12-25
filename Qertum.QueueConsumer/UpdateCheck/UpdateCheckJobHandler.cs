using Microsoft.EntityFrameworkCore;
using Qertum.Services;
using Qertum.Services.BackgroundJobs;

namespace Qertum.QueueConsumer.UpdateCheck;

/// <summary>
/// Runs <see cref="WellKnownJobTypes.UpdateCheck"/>: asks the release feed for the newest release and stores the
/// result in the <c>UpdateCheckStatus</c> row. A feed failure is a stored state, never a job failure, so it is not
/// retried and does not show up as a failed job.
/// </summary>
internal sealed class UpdateCheckJobHandler(
    CertificateRequestDbContext db,
    ReleaseFeedClient feed,
    ILogger<UpdateCheckJobHandler> logger,
    TimeProvider? timeProvider = null) : IBackgroundJobHandler
{
    public const string ConcurrencyKey = "update-check";
    public const string RequestedBy = "update-check-scheduler";
    public const string DisabledResult = "skipped: update check disabled";

    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

    /// <summary>First check five minutes after start, then every <c>IntervalHours</c>; queued only while the switch is on.</summary>
    public static IntervalJob Schedule(UpdateCheckOptions options) => new(
        WellKnownJobTypes.UpdateCheck, ConcurrencyKey, RequestedBy,
        InitialDelay: TimeSpan.FromMinutes(5),
        Interval: TimeSpan.FromHours(options.IntervalHours),
        // Read-only check: AsNoTracking, so a scheduler tick never creates the settings row.
        IsWanted: async (services, ct) => await services.GetRequiredService<CertificateRequestDbContext>().Settings
            .AsNoTracking().AnyAsync(s => s.CheckForUpdates, ct));

    public string JobType => WellKnownJobTypes.UpdateCheck;

    public async Task<string?> HandleAsync(BackgroundJob job, CancellationToken cancellationToken)
    {
        // Re-read per run: the switch may have been turned off while the job waited.
        var enabled = await db.Settings.AsNoTracking().AnyAsync(s => s.CheckForUpdates, cancellationToken);
        if (!enabled) return DisabledResult;

        var result = await feed.FetchAsync(cancellationToken);
        var now = clock.GetUtcNow().UtcDateTime;

        var status = await db.UpdateCheckStatus.FirstOrDefaultAsync(s => s.Id == 1, cancellationToken);
        if (status is null)
        {
            status = new UpdateCheckStatus { Id = 1 };
            db.UpdateCheckStatus.Add(status);
        }

        status.LastAttemptUtc = now;
        string summary;
        if (result.Error is null)
        {
            status.LatestVersion = result.LatestVersion;
            status.ReleaseUrl = result.ReleaseUrl;
            status.LastSuccessUtc = now;
            status.LastError = null;
            summary = $"latest release {result.LatestVersion}";
        }
        else
        {
            status.LastError = CleanError(result.Error);
            summary = $"release feed unreachable: {status.LastError}";
            logger.LogInformation("Update check could not read the release feed: {Reason}", LogText.SingleLine(status.LastError));
        }

        await db.SaveChangesAsync(cancellationToken);
        return summary;
    }

    /// <summary>Control characters become spaces; the text is cut to <see cref="UpdateCheckStatus.MaxErrorLength"/>.</summary>
    internal static string CleanError(string error)
    {
        var chars = error.Select(c => char.IsControl(c) ? ' ' : c).ToArray();
        var text = new string(chars);
        return text.Length <= UpdateCheckStatus.MaxErrorLength ? text : text[..UpdateCheckStatus.MaxErrorLength];
    }
}
