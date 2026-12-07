using MimeKit;
using Qertum.Services;

namespace Qertum.QueueConsumer;

/// <summary>A recipient the SMTP server refused, with its SMTP status code.</summary>
internal sealed record SmtpRejection(string Address, int StatusCode);

/// <summary>
/// Sends one message over SMTP (the seam <see cref="EmailSender"/> is tested through). Returns the recipients the server
/// refused while accepting the message for the others; throws MailKit's exceptions (or <see cref="IOException"/>) when
/// the message was not sent.
/// </summary>
internal interface ISmtpTransport
{
    Task<IReadOnlyList<SmtpRejection>> SendAsync(MimeMessage message, SmtpOptions options, CancellationToken cancellationToken);
}
