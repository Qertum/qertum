namespace Qertum.Services;

/// <summary>
/// The enqueue-side half of a notification channel, used wherever events are raised and subscriptions are saved:
/// whether the channel is available, and where one event goes for one target. Sending is the channel's
/// <c>INotificationSender</c>, which lives in the QueueConsumer only.
/// </summary>
public interface INotificationChannel
{
    /// <summary>The channel this implementation serves.</summary>
    NotificationChannelKind Kind { get; }

    /// <summary>Whether targets on this channel can be saved and delivered on this server.</summary>
    NotificationChannelStatus GetStatus();

    /// <summary>
    /// Where one event goes for <paramref name="target"/>, frozen into the delivery row at enqueue time so a retry is
    /// unaffected by later edits. <paramref name="placeholders"/> are the event's allowlisted values.
    /// </summary>
    NotificationResolvedTarget Resolve(NotificationTarget target, IReadOnlyDictionary<string, string?> placeholders);
}

/// <summary>A target's destination for one event.</summary>
/// <param name="Url">Webhook: the URL with placeholders substituted.</param>
/// <param name="Recipients">Email: the addresses to send to.</param>
public sealed record NotificationResolvedTarget(string? Url, IReadOnlyList<string>? Recipients);
