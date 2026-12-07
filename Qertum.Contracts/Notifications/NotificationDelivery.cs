namespace Qertum.Services;

/// <summary>
/// One pending or completed delivery of one event to one target (the outbox). <see cref="NextAttemptAfterUtc"/> is the
/// only gate on when it is sent.
/// </summary>
public sealed class NotificationDelivery
{
    /// <summary>Unique identifier; sent to webhook receivers as <c>X-Webhook-Delivery</c>.</summary>
    public Guid Id { get; init; }

    /// <summary>The subscription whose match produced this delivery.</summary>
    public NotificationSubscriptionId SubscriptionId { get; init; }

    /// <summary>The target this delivery goes to.</summary>
    public NotificationTargetId TargetId { get; init; }

    /// <summary>The target's channel, recorded so history and metrics need not load the target.</summary>
    public NotificationChannelKind Channel { get; init; }

    /// <summary>Event type string (e.g. <c>"Issued"</c>).</summary>
    public string EventType { get; init; } = string.Empty;

    /// <summary>ID of the resource that triggered the event, where it has one.</summary>
    public Guid? ResourceId { get; init; }

    /// <summary>Display name of the resource at the time of the event.</summary>
    public string? ResourceName { get; init; }

    /// <summary>The event body as JSON: the webhook body, and what every channel renders from.</summary>
    public string Payload { get; init; } = string.Empty;

    /// <summary>Webhook only: the URL with its placeholders substituted at enqueue time.</summary>
    public string? ResolvedUrl { get; init; }

    /// <summary>Email only: the recipients frozen at enqueue time (personal data).</summary>
    public List<string>? ResolvedRecipients { get; init; }

    /// <summary>Delivery status: <c>Pending</c>, <c>Delivered</c>, or <c>Failed</c>.</summary>
    public string Status { get; set; } = "Pending";

    /// <summary>Number of delivery attempts made so far.</summary>
    public int AttemptCount { get; set; }

    /// <summary>Earliest UTC time at which the next attempt may be made.</summary>
    public DateTime NextAttemptAfterUtc { get; set; }

    /// <summary>Error from the most recent failed attempt, or a note on a partly delivered one.</summary>
    public string? LastErrorMessage { get; set; }

    /// <summary>UTC timestamp when the outbox entry was created.</summary>
    public DateTime CreatedAtUtc { get; init; }
}
