using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;

namespace Qertum.Services;

/// <summary>Creates a notification subscription, or changes its fields and, when <see cref="Targets"/> is given, its whole target set.</summary>
public sealed class SaveNotificationSubscriptionRequest
{
    /// <summary>Human-readable display name.</summary>
    [StringLength(200)]
    public string Name { get; init; } = string.Empty;

    /// <summary>The event family the subscription receives.</summary>
    public WebhookEventFamily Family { get; init; } = WebhookEventFamily.CertificateRequest;

    /// <summary>JSON array naming the subset of <see cref="Family"/> to deliver; an empty array means the whole family.</summary>
    public string EventsJson { get; init; } = "[]";

    /// <summary>When <see langword="false"/>, none of the targets receives anything.</summary>
    public bool IsEnabled { get; init; } = true;

    /// <summary>
    /// The whole target set, 0 to 10, or <see langword="null"/>. On create, null or empty starts without targets (add
    /// them through <c>/targets</c>). On update, null changes only the subscription's own fields and keeps the targets;
    /// a list replaces the set: a target is matched by <c>id</c>, one without an id is new, and an existing target
    /// missing from the list is removed.
    /// </summary>
    public List<SaveNotificationTargetRequest>? Targets { get; init; }
}

/// <summary>
/// One target in a <see cref="SaveNotificationSubscriptionRequest"/>; <c>channel</c> names its kind and is required.
/// Not abstract so that a target sent without <c>channel</c> still binds, as this base type, and validation refuses it
/// with a 400 instead of the serializer failing.
/// </summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "channel")]
[JsonDerivedType(typeof(SaveWebhookTargetRequest), "Webhook")]
[JsonDerivedType(typeof(SaveEmailTargetRequest), "Email")]
[JsonDerivedType(typeof(SaveSlackTargetRequest), "Slack")]
public class SaveNotificationTargetRequest
{
    /// <summary>The existing target's id on update; absent for a new target.</summary>
    public Guid? Id { get; init; }

    /// <summary>When <see langword="false"/>, this target receives nothing while the subscription's others do.</summary>
    public bool IsEnabled { get; init; } = true;

    /// <summary>The channel this request describes; <see langword="null"/> when <c>channel</c> was not sent.</summary>
    [JsonIgnore]
    public virtual NotificationChannelKind? Channel => null;
}

/// <summary>A webhook target: POST of the event body to <see cref="Url"/>.</summary>
public sealed class SaveWebhookTargetRequest : SaveNotificationTargetRequest
{
    /// <inheritdoc />
    [JsonIgnore]
    public override NotificationChannelKind? Channel => NotificationChannelKind.Webhook;

    /// <summary>Absolute http or https URL; may hold <c>{field}</c> placeholders of the family.</summary>
    [StringLength(2000)]
    public string Url { get; init; } = string.Empty;

    /// <summary>HMAC-SHA256 signing secret. On update <see langword="null"/> keeps the stored one, an empty string clears it.</summary>
    public string? Secret { get; init; }
}

/// <summary>An email target: the event mailed to fixed addresses through the configured SMTP server.</summary>
public sealed class SaveEmailTargetRequest : SaveNotificationTargetRequest
{
    /// <inheritdoc />
    [JsonIgnore]
    public override NotificationChannelKind? Channel => NotificationChannelKind.Email;

    /// <summary>1 to 20 plain addresses (no display names), each once.</summary>
    public List<string> Recipients { get; init; } = [];

    /// <summary><c>Notice</c> family only: also send to the certificate's contact.</summary>
    public bool IncludeCertificateContact { get; init; }
}

/// <summary>A Slack target: a Block Kit message to an incoming webhook.</summary>
public sealed class SaveSlackTargetRequest : SaveNotificationTargetRequest
{
    /// <inheritdoc />
    [JsonIgnore]
    public override NotificationChannelKind? Channel => NotificationChannelKind.Slack;

    /// <summary>
    /// The incoming-webhook URL (<c>https://hooks.slack.com/services/…</c>). Required for a new target; on update
    /// <see langword="null"/> keeps the stored one. It cannot be cleared.
    /// </summary>
    [StringLength(SlackWebhookUrl.MaxLength)]
    public string? Url { get; init; }
}
