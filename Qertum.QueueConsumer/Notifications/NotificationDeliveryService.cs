using Microsoft.EntityFrameworkCore;
using Qertum.Services;

namespace Qertum.QueueConsumer;

/// <summary>
/// Drains the notification outbox: every due <see cref="NotificationDelivery"/> goes to the sender for its channel;
/// the result decides delivered, retry (backoff <c>min(2^n * 30 s, 86400 s)</c>, or the receiver's longer delay) or
/// failed (after 5 attempts, or at once when retrying cannot help).
/// </summary>
internal sealed class NotificationDeliveryService : BackgroundService
{
    private const int MaxRetries = 5;
    private const int BatchSize = 50;

    private readonly IServiceScopeFactory _serviceScopeFactory;
    private readonly ILogger<NotificationDeliveryService> _logger;
    private readonly Dictionary<NotificationChannelKind, INotificationSender> _senders = [];
    private readonly OperationsMetrics? _metrics;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _pollInterval;

    public NotificationDeliveryService(
        IServiceScopeFactory serviceScopeFactory,
        ILogger<NotificationDeliveryService> logger,
        Microsoft.Extensions.Options.IOptions<WebhookDeliveryOptions> options,
        IEnumerable<INotificationSender> senders,
        OperationsMetrics? metrics = null,
        TimeProvider? timeProvider = null)
    {
        _serviceScopeFactory = serviceScopeFactory;
        _logger = logger;
        _metrics = metrics;
        _clock = timeProvider ?? TimeProvider.System;
        _pollInterval = TimeSpan.FromSeconds(options.Value.DeliveryPollIntervalSeconds);
        foreach (var sender in senders)
        {
            if (!_senders.TryAdd(sender.Kind, sender))
                throw new InvalidOperationException($"Two notification senders are registered for the {sender.Kind} channel.");
        }
    }

    // One loop per channel, each with its own database scope, save and poll timer, so a slow channel (an SMTP server
    // that drops packets) never holds back another channel's rows, in this round or the next.
    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        Task.WhenAll(Enum.GetValues<NotificationChannelKind>().Select(channel => RunChannelAsync(channel, stoppingToken)));

    private async Task RunChannelAsync(NotificationChannelKind channel, CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await ProcessPendingAsync(channel, stoppingToken);
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                _logger.LogWarning(ex, "Notification delivery scan for {Channel} failed; will retry in {Interval}.", channel, _pollInterval);
            }

            await Task.Delay(_pollInterval, stoppingToken);
        }
    }

    private async Task ProcessPendingAsync(NotificationChannelKind channel, CancellationToken cancellationToken)
    {
        await using var scope = _serviceScopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();

        var pending = await db.NotificationDeliveries
            .Where(d => d.Channel == channel && d.Status == "Pending" && d.NextAttemptAfterUtc <= _clock.GetUtcNow().UtcDateTime)
            .OrderBy(d => d.CreatedAtUtc)
            .Take(BatchSize)
            .ToListAsync(cancellationToken);

        if (pending.Count == 0) return;

        // Every referenced target and subscription in one query each.
        var targetIds = pending.Select(d => d.TargetId).Distinct().ToList();
        var targets = await db.NotificationTargets.AsNoTracking()
            .Where(t => targetIds.Contains(t.Id))
            .ToDictionaryAsync(t => t.Id, cancellationToken);
        var subscriptionIds = pending.Select(d => d.SubscriptionId).Distinct().ToList();
        var subscriptions = await db.NotificationSubscriptions.AsNoTracking()
            .Where(s => subscriptionIds.Contains(s.Id))
            .ToDictionaryAsync(s => s.Id, s => s.IsEnabled, cancellationToken);
        // 1.0 webhook rows keep their wording; other channels name what they are.
        var what = channel == NotificationChannelKind.Webhook ? "Webhook" : $"{channel} target";

        foreach (var delivery in pending)
        {
            // A missing or disabled target fails without an attempt, as 1.0 webhooks did.
            string? refusal = null;
            if (!targets.TryGetValue(delivery.TargetId, out var target) ||
                !subscriptions.TryGetValue(delivery.SubscriptionId, out var subscriptionEnabled))
                refusal = $"{what} not found.";
            else if (!subscriptionEnabled || !target.IsEnabled)
                refusal = $"{what} is disabled.";

            if (refusal is not null)
            {
                delivery.Status = "Failed";
                delivery.LastErrorMessage = refusal;
                Record(delivery, "failed");
                continue;
            }

            NotificationSendResult result;
            try
            {
                result = _senders.TryGetValue(target!.Channel, out var sender)
                    ? await sender.SendAsync(delivery, target, cancellationToken)
                    : new NotificationSendResult.Permanent($"No sender for channel {target.Channel}.");
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                // A sender that throws must not stop the batch: rows already sent would never be saved as sent and go
                // out again on every poll. The attempt counts, so the row fails after the usual limit. The log gets
                // the exception type only: a server's message can echo recipient addresses.
                result = new NotificationSendResult.Retry(ex.Message, null, ex.GetType().Name);
            }

            Apply(delivery, result);
        }

        await db.SaveChangesAsync(cancellationToken);
    }

    private void Apply(NotificationDelivery delivery, NotificationSendResult result)
    {
        delivery.AttemptCount++;
        switch (result)
        {
            case NotificationSendResult.Delivered delivered:
                delivery.Status = "Delivered";
                delivery.LastErrorMessage = delivered.Note;
                Record(delivery, "delivered");
                return;

            case NotificationSendResult.Permanent permanent:
                delivery.Status = "Failed";
                delivery.LastErrorMessage = permanent.Reason;
                Record(delivery, "failed");
                _logger.LogWarning("Notification {DeliveryId} ({Channel}) failed permanently: {Error}",
                    delivery.Id, delivery.Channel, permanent.LogReason ?? permanent.Reason);
                return;

            case NotificationSendResult.Retry retry:
                delivery.LastErrorMessage = retry.Error;
                if (delivery.AttemptCount >= MaxRetries)
                {
                    delivery.Status = "Failed";
                    Record(delivery, "failed");
                    _logger.LogWarning("Notification {DeliveryId} ({Channel}) permanently failed after {Attempts} attempts: {Error}",
                        delivery.Id, delivery.Channel, delivery.AttemptCount, retry.LogError ?? retry.Error);
                    return;
                }

                // Exponential backoff capped at 24 hours, or the receiver's own longer delay.
                var backoff = TimeSpan.FromSeconds(Math.Min(Math.Pow(2, delivery.AttemptCount) * 30, 86400));
                var delay = retry.After is { } after && after > backoff ? after : backoff;
                delivery.NextAttemptAfterUtc = _clock.GetUtcNow().UtcDateTime.Add(delay);
                Record(delivery, "retry");
                _logger.LogWarning("Notification {DeliveryId} ({Channel}) attempt {Attempt} failed: {Error}. Next retry at {Next:u}.",
                    delivery.Id, delivery.Channel, delivery.AttemptCount, retry.LogError ?? retry.Error, delivery.NextAttemptAfterUtc);
                return;
        }
    }

    private void Record(NotificationDelivery delivery, string outcome) =>
        _metrics?.WebhookDeliveries.Add(1,
            new KeyValuePair<string, object?>("outcome", outcome),
            new KeyValuePair<string, object?>("channel", delivery.Channel.ToString().ToLowerInvariant()));
}
