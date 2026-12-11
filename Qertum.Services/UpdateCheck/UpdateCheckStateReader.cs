using Microsoft.EntityFrameworkCore;

namespace Qertum.Services.UpdateCheck;

/// <summary>Computes the update check state from the stored switch and the job's last result.</summary>
public interface IUpdateCheckStateReader
{
    /// <summary>
    /// The state against <paramref name="runningVersion"/> (the API's own version). Read-only: never
    /// inserts the settings or status row.
    /// </summary>
    Task<UpdateCheckInfo> ReadAsync(string runningVersion, CancellationToken cancellationToken = default);
}

/// <inheritdoc />
public sealed class UpdateCheckStateReader(CertificateRequestDbContext db) : IUpdateCheckStateReader
{
    private static readonly UpdateCheckInfo Disabled = new(UpdateCheckState.Disabled, null, null, null, null, null);

    /// <inheritdoc />
    public async Task<UpdateCheckInfo> ReadAsync(string runningVersion, CancellationToken cancellationToken = default)
    {
        var enabled = await db.Settings.AsNoTracking().Where(s => s.Id == 1)
            .Select(s => s.CheckForUpdates).FirstOrDefaultAsync(cancellationToken);
        if (!enabled) return Disabled;

        var status = await db.UpdateCheckStatus.AsNoTracking().FirstOrDefaultAsync(s => s.Id == 1, cancellationToken);
        var state = Decide(runningVersion, status);
        return new UpdateCheckInfo(state, status?.LatestVersion, status?.ReleaseUrl,
            status?.LastSuccessUtc, status?.LastAttemptUtc, status?.LastError);
    }

    private static UpdateCheckState Decide(string runningVersion, UpdateCheckStatus? status)
    {
        if (!ReleaseVersion.TryParse(runningVersion, out var running)) return UpdateCheckState.Development;
        if (status?.LastSuccessUtc is not { } success || status.LastAttemptUtc > success)
            return UpdateCheckState.Unreachable;
        return ReleaseVersion.TryParse(status.LatestVersion, out var latest) && latest!.CompareTo(running) > 0
            ? UpdateCheckState.UpdateAvailable
            : UpdateCheckState.UpToDate;
    }
}
