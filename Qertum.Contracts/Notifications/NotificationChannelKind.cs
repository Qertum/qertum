using System.Text.Json.Serialization;

namespace Qertum.Services;

/// <summary>How a notification target delivers: the channel. Serialized and stored as its name.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<NotificationChannelKind>))]
public enum NotificationChannelKind
{
    /// <summary>An HTTP POST of the event body to a URL, optionally HMAC-signed.</summary>
    Webhook,

    /// <summary>A plain-text email through the SMTP server the operator configured.</summary>
    Email,

    /// <summary>A Block Kit message to a Slack incoming webhook.</summary>
    Slack
}
