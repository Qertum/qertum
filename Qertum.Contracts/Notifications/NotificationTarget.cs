using System.ComponentModel.DataAnnotations.Schema;
using System.Text.Json.Serialization;

namespace Qertum.Services;

/// <summary>
/// One destination of a <see cref="NotificationSubscription"/>. Each channel is a subclass; the JSON discriminator
/// <c>channel</c> names it (<c>Webhook</c>, <c>Email</c>).
/// </summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "channel")]
[JsonDerivedType(typeof(WebhookTarget), "Webhook")]
[JsonDerivedType(typeof(EmailTarget), "Email")]
public abstract class NotificationTarget
{
    /// <summary>Unique identifier.</summary>
    public NotificationTargetId Id { get; set; }

    /// <summary>The subscription this target belongs to.</summary>
    public NotificationSubscriptionId SubscriptionId { get; set; }

    /// <summary>
    /// The channel, fixed by the subclass. Not serialized: the JSON discriminator <c>channel</c> already carries it.
    /// It is the stored discriminator column.
    /// </summary>
    [JsonIgnore]
    public NotificationChannelKind Channel { get; protected init; }

    /// <summary>When <see langword="false"/>, this target receives nothing while the subscription's others do.</summary>
    public bool IsEnabled { get; set; } = true;

    /// <summary>UTC timestamp when the target was created.</summary>
    public DateTime CreatedAtUtc { get; set; }

    /// <summary>UTC timestamp of the last update.</summary>
    public DateTime UpdatedAtUtc { get; set; }
}

/// <summary>A target that POSTs the event body to a URL, as 1.0 webhooks did.</summary>
public sealed class WebhookTarget : NotificationTarget
{
    /// <summary>A webhook target.</summary>
    public WebhookTarget() => Channel = NotificationChannelKind.Webhook;

    /// <summary>Target URL; may hold <c>{field}</c> placeholders resolved per delivery.</summary>
    public string Url { get; set; } = string.Empty;

    /// <summary>
    /// Optional HMAC-SHA256 signing secret, sent as <c>X-Webhook-Signature: sha256=&lt;hex&gt;</c>. Stored encrypted at
    /// rest and never serialized: read only <see cref="HasSecret"/>.
    /// </summary>
    [JsonIgnore]
    public string? Secret { get; set; }

    /// <summary>Whether a signing secret is set; the secret itself is never returned.</summary>
    [NotMapped]
    public bool HasSecret => !string.IsNullOrEmpty(Secret);
}

/// <summary>A target that emails the event to a fixed list of addresses through the configured SMTP server.</summary>
public sealed class EmailTarget : NotificationTarget
{
    /// <summary>An email target.</summary>
    public EmailTarget() => Channel = NotificationChannelKind.Email;

    /// <summary>The addresses that receive every delivery (personal data).</summary>
    public List<string> Recipients { get; set; } = [];

    /// <summary>
    /// For the <c>Notice</c> family only: also send to the certificate's contact (<c>contactEmail</c>, which only
    /// that family carries).
    /// </summary>
    public bool IncludeCertificateContact { get; set; }
}
