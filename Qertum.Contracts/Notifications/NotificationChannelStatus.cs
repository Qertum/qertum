namespace Qertum.Services;

/// <summary>Whether a notification channel can be used on this server.</summary>
/// <param name="Kind">The channel.</param>
/// <param name="Available">Whether targets on this channel can be saved and delivered.</param>
/// <param name="Reason">Why the channel is unavailable; <see langword="null"/> when it is available.</param>
/// <param name="PlainText">
/// Email only: the operator configured SMTP without TLS, so messages cross the network unencrypted. Never the host.
/// </param>
public sealed record NotificationChannelStatus(NotificationChannelKind Kind, bool Available, string? Reason, bool PlainText = false);
