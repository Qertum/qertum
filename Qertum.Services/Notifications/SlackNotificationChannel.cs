namespace Qertum.Services;

/// <summary>
/// The Slack channel's enqueue side: always available. It resolves nothing into the delivery row: the URL is the
/// credential, so the sender reads it from the target at send time instead of every row keeping a copy.
/// </summary>
internal sealed class SlackNotificationChannel : INotificationChannel
{
    public NotificationChannelKind Kind => NotificationChannelKind.Slack;

    public NotificationChannelStatus GetStatus() => new(Kind, Available: true, Reason: null);

    public NotificationResolvedTarget Resolve(NotificationTarget target, IReadOnlyDictionary<string, string?> placeholders) =>
        new(null, null);
}
