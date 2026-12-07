namespace Qertum.Services;

/// <summary>Body of <c>POST /v1/notifications/subscriptions/{id}/test</c>.</summary>
/// <param name="TargetId">Only this target; absent sends to every enabled target.</param>
public sealed record SendNotificationTestRequest(Guid? TargetId = null);

/// <summary>Answer of a test send.</summary>
/// <param name="Queued">Delivery rows queued: 0 when the subscription or the chosen target is disabled.</param>
public sealed record SendNotificationTestResponse(int Queued);

/// <summary>One delivery in the history: never the payload, never the resolved URL or recipients.</summary>
/// <param name="Id">The delivery id (sent to webhook receivers as <c>X-Webhook-Delivery</c>).</param>
/// <param name="SubscriptionId">The subscription whose match produced it.</param>
/// <param name="TargetId">The target it goes to.</param>
/// <param name="Channel">The target's channel.</param>
/// <param name="EventType">The event name.</param>
/// <param name="ResourceName">The resource's display name, where the family carries one.</param>
/// <param name="Status"><c>Pending</c>, <c>Delivered</c> or <c>Failed</c>.</param>
/// <param name="AttemptCount">Attempts made so far.</param>
/// <param name="NextAttemptAfterUtc">Earliest next attempt, while pending.</param>
/// <param name="LastErrorMessage">The last error, or a note on a partly delivered one.</param>
/// <param name="CreatedAtUtc">When the event was queued.</param>
public sealed record NotificationDeliveryResponse(
    Guid Id,
    NotificationSubscriptionId SubscriptionId,
    NotificationTargetId TargetId,
    NotificationChannelKind Channel,
    string EventType,
    string? ResourceName,
    string Status,
    int AttemptCount,
    DateTime NextAttemptAfterUtc,
    string? LastErrorMessage,
    DateTime CreatedAtUtc);
