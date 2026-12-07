using Qertum.Services.Webhooks;

namespace Qertum.Services;

/// <summary>The webhook channel's enqueue side: always available; resolves the URL's placeholders.</summary>
internal sealed class WebhookNotificationChannel : INotificationChannel
{
    public NotificationChannelKind Kind => NotificationChannelKind.Webhook;

    public NotificationChannelStatus GetStatus() => new(Kind, Available: true, Reason: null);

    public NotificationResolvedTarget Resolve(NotificationTarget target, IReadOnlyDictionary<string, string?> placeholders) =>
        new(WebhookUrlTemplate.Resolve(((WebhookTarget)target).Url, placeholders), null);
}
