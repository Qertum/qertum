namespace Qertum.Services;

/// <summary>
/// What to notify about: one event family, optionally narrowed to some of its events, delivered to every enabled
/// target in <see cref="Targets"/>. The family and events are chosen once for all of the subscription's channels.
/// </summary>
public sealed class NotificationSubscription
{
    /// <summary>Unique identifier. A subscription migrated from a 1.0 webhook keeps that webhook's id.</summary>
    public NotificationSubscriptionId Id { get; set; }

    /// <summary>Human-readable display name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>The single event family this subscription receives; <see cref="EventsJson"/> narrows it.</summary>
    public WebhookEventFamily Family { get; set; } = WebhookEventFamily.CertificateRequest;

    /// <summary>
    /// JSON array naming the subset of <see cref="Family"/> to deliver (e.g. <c>["Issued","Revoked"]</c>).
    /// An empty array, the default, means every event in the family.
    /// </summary>
    public string EventsJson { get; set; } = "[]";

    /// <summary>When <see langword="false"/>, none of the subscription's targets receives anything.</summary>
    public bool IsEnabled { get; set; } = true;

    /// <summary>UTC timestamp when the subscription was created.</summary>
    public DateTime CreatedAtUtc { get; set; }

    /// <summary>UTC timestamp of the last update.</summary>
    public DateTime UpdatedAtUtc { get; set; }

    /// <summary>Where and how the events are delivered: one or more targets, each on its own channel.</summary>
    public List<NotificationTarget> Targets { get; set; } = [];
}
