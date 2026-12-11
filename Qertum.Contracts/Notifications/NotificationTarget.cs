using System.ComponentModel.DataAnnotations.Schema;
using System.Text.Json.Serialization;

namespace Qertum.Services;

/// <summary>
/// One destination of a <see cref="NotificationSubscription"/>. Each channel is a subclass; the JSON discriminator
/// <c>channel</c> names it (<c>Webhook</c>, <c>Email</c>, <c>Slack</c>).
/// </summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "channel")]
[JsonDerivedType(typeof(WebhookTarget), "Webhook")]
[JsonDerivedType(typeof(EmailTarget), "Email")]
[JsonDerivedType(typeof(SlackTarget), "Slack")]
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

    /// <summary>
    /// Whether a signing secret is set; the secret itself is never returned. Computed from <see cref="Secret"/> where
    /// the secret is loaded (the server); a client that deserialized the target reads the value it was sent.
    /// </summary>
    [NotMapped]
    public bool HasSecret
    {
        get => Secret is not null ? Secret.Length > 0 : _hasSecret;
        set => _hasSecret = value;
    }

    private bool _hasSecret;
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

/// <summary>A target that posts a Block Kit message to a Slack incoming webhook.</summary>
public sealed class SlackTarget : NotificationTarget
{
    /// <summary>A Slack target.</summary>
    public SlackTarget() => Channel = NotificationChannelKind.Slack;

    /// <summary>
    /// The incoming-webhook URL, which is the credential: stored encrypted at rest and never serialized. Read only
    /// <see cref="HasUrl"/> and <see cref="MaskedUrl"/>.
    /// </summary>
    [JsonIgnore]
    public string? Url { get; set; }

    /// <summary>
    /// Whether a URL is stored. Computed from <see cref="Url"/> where the URL is loaded (the server); a client that
    /// deserialized the target reads the value it was sent.
    /// </summary>
    [NotMapped]
    public bool HasUrl
    {
        get => Url is not null ? Url.Length > 0 : _hasUrl;
        set => _hasUrl = value;
    }

    /// <summary>
    /// The URL with its token hidden (<c>hooks.slack.com/services/T…/B…/••••</c>); computed from <see cref="Url"/> on
    /// the server, the value sent on a client.
    /// </summary>
    [NotMapped]
    public string? MaskedUrl
    {
        get => Url is not null ? SlackWebhookUrl.Mask(Url) : _maskedUrl;
        set => _maskedUrl = value;
    }

    private bool _hasUrl;
    private string? _maskedUrl;
}
