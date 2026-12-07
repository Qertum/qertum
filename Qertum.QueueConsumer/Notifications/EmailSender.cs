using MailKit;
using MailKit.Net.Smtp;
using Microsoft.Extensions.Options;
using MimeKit;
using Qertum.Services;

namespace Qertum.QueueConsumer;

/// <summary>
/// Sends an email delivery: one plain-text message per row, rendered from the event body, to the recipients frozen at
/// enqueue time in <c>Bcc</c> (they never see each other), <c>To</c> the sender itself. SMTP 4xx and connection
/// failures retry; 5xx is permanent; refused recipients among accepted ones are recorded and the row is delivered.
/// </summary>
internal sealed class EmailSender(
    ISmtpTransport transport,
    IOptions<SmtpOptions> smtp,
    IOptions<NotificationsOptions> notifications,
    ILogger<EmailSender> logger) : INotificationSender
{
    internal const string NotConfigured = "SMTP not configured";

    public NotificationChannelKind Kind => NotificationChannelKind.Email;

    public async Task<NotificationSendResult> SendAsync(NotificationDelivery delivery, NotificationTarget target,
        CancellationToken cancellationToken)
    {
        var options = smtp.Value;
        if (!options.IsConfigured)
            return new NotificationSendResult.Permanent(NotConfigured);
        if (delivery.ResolvedRecipients is not { Count: > 0 } recipients)
            return new NotificationSendResult.Permanent("No recipients.");

        // Every outcome is stored on the row (only settings.edit holders read it); the log gets a text without addresses.
        try
        {
            var message = Build(delivery, recipients, options);
            var rejected = await transport.SendAsync(message, options, cancellationToken);
            if (rejected.Count == 0)
            {
                logger.LogInformation("Email {DeliveryId} ({Event}) sent to {Count} recipient(s).",
                    delivery.Id, LogText.SingleLine(delivery.EventType), recipients.Count);
                return new NotificationSendResult.Delivered();
            }

            var note = "Rejected: " + string.Join(", ", rejected.Select(r => r.Address));
            var logNote = $"Rejected: {rejected.Count} recipient(s)";
            if (rejected.Count < recipients.Count)
                return new NotificationSendResult.Delivered(note);
            return rejected.All(r => r.StatusCode >= 500)
                ? new NotificationSendResult.Permanent(note, logNote)
                : new NotificationSendResult.Retry(note, null, logNote);
        }
        catch (ParseException ex)
        {
            // A stored recipient that does not parse cannot become deliverable by retrying.
            return new NotificationSendResult.Permanent($"A recipient address cannot be used: {ex.Message}", "A recipient address cannot be used");
        }
        catch (SmtpCommandException ex)
        {
            // The server's text can echo addresses: stored, not logged.
            var error = $"SMTP {(int)ex.StatusCode}: {ex.Message}";
            var logError = $"SMTP {(int)ex.StatusCode} ({ex.ErrorCode})";
            return (int)ex.StatusCode >= 500
                ? new NotificationSendResult.Permanent(error, logError)
                : new NotificationSendResult.Retry(error, null, logError);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // Connection, TLS (SslHandshakeException), a server without STARTTLS (NotSupportedException), protocol,
            // authentication, I/O and timeouts: counted retries, so an operator can fix the SMTP settings meanwhile.
            return new NotificationSendResult.Retry(ex.Message, null, ex.GetType().Name);
        }
    }

    private MimeMessage Build(NotificationDelivery delivery, IReadOnlyList<string> recipients, SmtpOptions options)
    {
        var rendered = NotificationMessageRenderer.Render(delivery.Payload, notifications.Value.PublicWebUrl);
        var from = new MailboxAddress(options.FromName, options.FromAddress);
        var message = new MimeMessage { Subject = rendered.Summary };
        message.From.Add(from);
        message.To.Add(new MailboxAddress(options.FromName, options.FromAddress));
        foreach (var recipient in recipients)
            message.Bcc.Add(MailboxAddress.Parse(recipient));
        // One id per delivery row: a retry after a lost answer carries the same id, so mail systems can drop the copy.
        message.MessageId = $"{delivery.Id}@{options.FromAddress[(options.FromAddress.LastIndexOf('@') + 1)..]}";

        var body = new System.Text.StringBuilder();
        body.AppendLine(rendered.Summary).AppendLine();
        foreach (var field in rendered.Fields)
            body.Append(field.Label).Append(": ").AppendLine(field.Value);
        if (rendered.Detail is { Length: > 0 } detail)
            body.Append("Note: ").AppendLine(detail);
        if (rendered.Actor is { Length: > 0 } actor)
            body.Append("By: ").AppendLine(actor);
        body.Append("At: ").AppendLine(rendered.Timestamp.ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture));
        if (rendered.Link is { } link)
            body.AppendLine().AppendLine(link);
        message.Body = new TextPart("plain") { Text = body.ToString() };
        return message;
    }
}
