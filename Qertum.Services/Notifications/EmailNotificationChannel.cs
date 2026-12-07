using Microsoft.Extensions.Options;
using Qertum.Services.Validators;

namespace Qertum.Services;

/// <summary>
/// The email channel's enqueue side: available only when the operator configured an SMTP host; resolves the
/// recipients, adding the certificate's contact for a target that asks for it (only the Notice family carries one).
/// </summary>
internal sealed class EmailNotificationChannel(IOptions<SmtpOptions> smtp) : INotificationChannel
{
    /// <summary>Why the email channel cannot be used: shown by the API, the Web UI and qca.</summary>
    internal const string NotConfigured = "Email notifications are not configured on this server.";

    public NotificationChannelKind Kind => NotificationChannelKind.Email;

    public NotificationChannelStatus GetStatus() => smtp.Value.IsConfigured
        ? new(Kind, Available: true, Reason: null, PlainText: smtp.Value.Security == SmtpSecurity.None)
        : new(Kind, Available: false, Reason: NotConfigured);

    public NotificationResolvedTarget Resolve(NotificationTarget target, IReadOnlyDictionary<string, string?> placeholders)
    {
        var email = (EmailTarget)target;
        var recipients = new List<string>(email.Recipients);
        if (email.IncludeCertificateContact &&
            placeholders.TryGetValue("contactEmail", out var contact) &&
            SaveNotificationSubscriptionRequestValidator.IsPlainAddress(contact) &&
            !recipients.Contains(contact!, StringComparer.OrdinalIgnoreCase))
            recipients.Add(contact!);
        return new NotificationResolvedTarget(null, recipients);
    }
}
