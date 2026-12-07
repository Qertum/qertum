using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Qertum.Services;
using Qertum.Services.BackgroundJobs;

namespace Qertum.QueueConsumer;

/// <summary>
/// Runs <see cref="WellKnownJobTypes.NotificationDeliveryRetention"/>: deletes delivered and failed notification
/// deliveries older than <c>Notifications:DeliveryRetentionDays</c> (email rows hold recipient addresses). Pending
/// rows are never deleted, whatever their age.
/// </summary>
internal sealed class NotificationDeliveryRetentionJobHandler(
    CertificateRequestDbContext db,
    IOptions<NotificationsOptions> options,
    TimeProvider time,
    ILogger<NotificationDeliveryRetentionJobHandler> logger) : IBackgroundJobHandler
{
    public const string ConcurrencyKey = "notification-delivery-retention";
    public const string RequestedBy = "notification-delivery-retention-scheduler";

    /// <summary>Five minutes after start, then daily.</summary>
    public static readonly IntervalJob Schedule = new(
        WellKnownJobTypes.NotificationDeliveryRetention, ConcurrencyKey, RequestedBy,
        InitialDelay: TimeSpan.FromMinutes(5), Interval: TimeSpan.FromDays(1));

    public string JobType => WellKnownJobTypes.NotificationDeliveryRetention;

    public async Task<string?> HandleAsync(BackgroundJob job, CancellationToken cancellationToken)
    {
        var cutoff = time.GetUtcNow().UtcDateTime.AddDays(-options.Value.DeliveryRetentionDays);
        var deleted = await db.NotificationDeliveries
            .Where(d => (d.Status == "Delivered" || d.Status == "Failed") && d.CreatedAtUtc < cutoff)
            .ExecuteDeleteAsync(cancellationToken);
        if (deleted > 0)
            logger.LogInformation("Notification delivery retention removed {Count} finished deliveries.", deleted);
        return $"deleted={deleted}";
    }
}
