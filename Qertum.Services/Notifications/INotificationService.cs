namespace Qertum.Services;

/// <summary>
/// Manages notification subscriptions and their targets; also raises events, as <see cref="INotificationPublisher"/>.
/// Every change is audited with the acting identity; audit details never carry a secret or an email address.
/// Requests are validated before they reach this service (<c>SaveNotificationSubscriptionRequestValidator</c>).
/// </summary>
public interface INotificationService : INotificationPublisher
{
    /// <summary>Every subscription with its targets, by name; with <paramref name="channel"/>, only those with a target on it.</summary>
    Task<IReadOnlyList<NotificationSubscription>> GetAllAsync(NotificationChannelKind? channel = null,
        CancellationToken cancellationToken = default);

    /// <summary>One subscription with its targets, or <see langword="null"/>.</summary>
    Task<NotificationSubscription?> GetByIdAsync(NotificationSubscriptionId id, CancellationToken cancellationToken = default);

    /// <summary>Creates a subscription with its targets; audited <c>NotificationSubscriptionCreated</c>.</summary>
    Task<NotificationSubscription> CreateAsync(SaveNotificationSubscriptionRequest request, string performedBy,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Changes a subscription's fields and, when <see cref="SaveNotificationSubscriptionRequest.Targets"/> is given,
    /// replaces its target set in the same save (targets matched by id; missing ones removed; a webhook secret of
    /// <see langword="null"/> is kept, <c>""</c> cleared); audited <c>NotificationSubscriptionUpdated</c>.
    /// <see langword="null"/> when the subscription does not exist.
    /// </summary>
    Task<NotificationSubscription?> UpdateAsync(NotificationSubscriptionId id, SaveNotificationSubscriptionRequest request,
        string performedBy, CancellationToken cancellationToken = default);

    /// <summary>Adds one target; audited <c>NotificationSubscriptionUpdated</c>. <see langword="null"/> when the subscription does not exist.</summary>
    Task<NotificationTarget?> AddTargetAsync(NotificationSubscriptionId id, SaveNotificationTargetRequest request, string performedBy,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Changes one target (a webhook secret of <see langword="null"/> is kept, <c>""</c> cleared); audited
    /// <c>NotificationSubscriptionUpdated</c>. <see langword="null"/> when the subscription or target does not exist;
    /// <see cref="ArgumentException"/> when <paramref name="request"/> names another channel than the target's.
    /// </summary>
    Task<NotificationTarget?> UpdateTargetAsync(NotificationSubscriptionId id, NotificationTargetId targetId,
        SaveNotificationTargetRequest request, string performedBy, CancellationToken cancellationToken = default);

    /// <summary>Removes one target and its deliveries; audited <c>NotificationSubscriptionUpdated</c>.</summary>
    Task<bool> RemoveTargetAsync(NotificationSubscriptionId id, NotificationTargetId targetId, string performedBy,
        CancellationToken cancellationToken = default);

    /// <summary>Deletes a subscription, its targets and their deliveries; audited <c>NotificationSubscriptionDeleted</c>.</summary>
    Task<bool> DeleteAsync(NotificationSubscriptionId id, string performedBy, CancellationToken cancellationToken = default);

    /// <summary>
    /// Queues a sample event of the subscription's family, marked as a test, to its enabled targets (or only
    /// <paramref name="targetId"/>), bypassing matching; audited <c>NotificationTestSent</c>. Returns the rows queued: 0
    /// when the subscription or target is unknown or disabled.
    /// </summary>
    Task<int> SendTestAsync(NotificationSubscriptionId id, NotificationTargetId? targetId, string performedBy,
        CancellationToken cancellationToken = default);

    /// <summary>Delivery history, newest first; <paramref name="take"/> is capped at 200.</summary>
    Task<IReadOnlyList<NotificationDelivery>> GetDeliveriesAsync(NotificationSubscriptionId? subscriptionId,
        NotificationChannelKind? channel, int skip, int take, CancellationToken cancellationToken = default);
}
