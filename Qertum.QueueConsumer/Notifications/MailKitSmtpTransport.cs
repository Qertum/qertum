using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using Qertum.Services;

namespace Qertum.QueueConsumer;

/// <summary>One connection per message through MailKit, with the operator's security, credentials and timeout.</summary>
internal sealed class MailKitSmtpTransport : ISmtpTransport
{
    public async Task<IReadOnlyList<SmtpRejection>> SendAsync(MimeMessage message, SmtpOptions options, CancellationToken cancellationToken)
    {
        using var client = new SmtpClient { Timeout = (int)TimeSpan.FromSeconds(options.TimeoutSeconds).TotalMilliseconds };
        var security = options.Security switch
        {
            SmtpSecurity.Implicit => SecureSocketOptions.SslOnConnect,
            SmtpSecurity.None => SecureSocketOptions.None,
            _ => SecureSocketOptions.StartTls
        };
        await client.ConnectAsync(options.Host, options.Port, security, cancellationToken);
        try
        {
            if (options.Username.Length > 0)
                await client.AuthenticateAsync(options.Username, options.Password, cancellationToken);
            var request = new RecordingSendRequest(message);
            await client.SendAsync(FormatOptions.Default, request, cancellationToken);
            return request.Rejected;
        }
        finally
        {
            await client.DisconnectAsync(quit: true, CancellationToken.None);
        }
    }

    /// <summary>
    /// Keeps going when a recipient is refused, recording it, instead of abandoning the whole message; when none is
    /// accepted nothing is sent and every recipient is reported, so the sender decides between retry and failure.
    /// </summary>
    private sealed class RecordingSendRequest(MimeMessage message) : SmtpSendRequest(message)
    {
        public List<SmtpRejection> Rejected { get; } = [];

        public override void OnRecipientNotAccepted(MailboxAddress recipient, SmtpResponse response) =>
            Rejected.Add(new SmtpRejection(recipient.Address, (int)response.StatusCode));

        public override void OnNoRecipientsAccepted()
        {
        }
    }
}
