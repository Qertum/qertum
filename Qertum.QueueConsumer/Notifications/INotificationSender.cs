using Qertum.Services;

namespace Qertum.QueueConsumer;

/// <summary>
/// The sending half of a notification channel (the enqueue half is <see cref="INotificationChannel"/>). The delivery
/// loop hands it each due row of its channel and applies the result; retries, backoff and the attempt limit are the
/// loop's, never the sender's.
/// </summary>
internal interface INotificationSender
{
    /// <summary>The channel this sender delivers.</summary>
    NotificationChannelKind Kind { get; }

    /// <summary>Makes one delivery attempt of <paramref name="delivery"/> to <paramref name="target"/>.</summary>
    Task<NotificationSendResult> SendAsync(NotificationDelivery delivery, NotificationTarget target, CancellationToken cancellationToken);
}

/// <summary>The outcome of one delivery attempt.</summary>
internal abstract record NotificationSendResult
{
    private NotificationSendResult() { }

    /// <summary>Delivered. <paramref name="Note"/> is kept as the row's last message (for example rejected recipients).</summary>
    public sealed record Delivered(string? Note = null) : NotificationSendResult;

    /// <summary>
    /// Not delivered; try again. <paramref name="After"/> is the receiver's requested delay, when it gave one.
    /// <paramref name="Error"/> is stored on the row; <paramref name="LogError"/>, when given, is what the log gets
    /// instead (it must never hold an email address or other personal data).
    /// </summary>
    public sealed record Retry(string Error, TimeSpan? After, string? LogError = null) : NotificationSendResult;

    /// <summary>Not delivered, and retrying cannot help. <paramref name="LogReason"/> as for <see cref="Retry"/>.</summary>
    public sealed record Permanent(string Reason, string? LogReason = null) : NotificationSendResult;
}
