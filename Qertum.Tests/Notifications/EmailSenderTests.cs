using System.Text.Json;
using MailKit.Net.Smtp;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using MimeKit;
using Qertum.QueueConsumer;
using Qertum.Services;

namespace Qertum.Tests.Notifications;

public sealed class EmailSenderTests
{
    private sealed class FakeTransport(Func<MimeMessage, IReadOnlyList<SmtpRejection>> send) : ISmtpTransport
    {
        public List<MimeMessage> Sent { get; } = [];

        public Task<IReadOnlyList<SmtpRejection>> SendAsync(MimeMessage message, SmtpOptions options, CancellationToken cancellationToken)
        {
            Sent.Add(message);
            return Task.FromResult(send(message));
        }
    }

    private static readonly SmtpOptions Configured = new()
    {
        Host = "smtp.example.com", FromAddress = "qertum@example.com", FromName = "Qertum CA"
    };

    private static EmailSender Sender(ISmtpTransport transport, SmtpOptions? smtp = null) =>
        new(transport, Options.Create(smtp ?? Configured),
            Options.Create(new NotificationsOptions { PublicWebUrl = "https://ca.example.com" }), NullLogger<EmailSender>.Instance);

    private static NotificationDelivery Delivery(params string[] recipients) => new()
    {
        Id = Guid.NewGuid(),
        Channel = NotificationChannelKind.Email,
        EventType = "CertificateExpiring",
        ResolvedRecipients = [.. recipients],
        Payload = JsonSerializer.Serialize(new
        {
            @event = "CertificateExpiring", family = "Notice", timestamp = new DateTime(2026, 11, 25, 9, 30, 0, DateTimeKind.Utc),
            performedBy = "notices-scheduler", resourceId = Guid.Parse("11111111-2222-3333-4444-555555555555"),
            resourceName = "www.example.com", detail = (string?)null,
            data = new Dictionary<string, string?> { ["daysLeft"] = "7", ["ownerTeam"] = "web" }
        }, new JsonSerializerOptions(JsonSerializerDefaults.Web))
    };

    private static readonly EmailTarget Target = new() { Recipients = ["pki@example.com"] };

    private static List<SmtpRejection> None(MimeMessage _) => [];

    [Fact]
    public async Task EmailDeliveryFailsPermanentlyWhenSmtpIsNotConfigured()
    {
        var transport = new FakeTransport(None);

        var result = await Sender(transport, new SmtpOptions()).SendAsync(Delivery("pki@example.com"), Target, CancellationToken.None);

        Assert.Equal(new NotificationSendResult.Permanent("SMTP not configured"), result);
        Assert.Empty(transport.Sent);
    }

    [Fact]
    public async Task RecipientsAreBccAndNeverInTo()
    {
        var transport = new FakeTransport(None);

        var result = await Sender(transport).SendAsync(Delivery("pki@example.com", "owner@example.com"), Target, CancellationToken.None);

        Assert.Equal(new NotificationSendResult.Delivered(), result);
        var message = Assert.Single(transport.Sent);
        Assert.Equal(["qertum@example.com"], message.To.Mailboxes.Select(m => m.Address));
        Assert.Equal(["pki@example.com", "owner@example.com"], message.Bcc.Mailboxes.Select(m => m.Address));
        Assert.Empty(message.Cc);
        var from = Assert.Single(message.From.Mailboxes);
        Assert.Equal(("Qertum CA", "qertum@example.com"), (from.Name, from.Address));
    }

    [Fact]
    public async Task BodyCarriesFieldsActorTimeAndLink()
    {
        var transport = new FakeTransport(None);
        var delivery = Delivery("pki@example.com");

        await Sender(transport).SendAsync(delivery, Target, CancellationToken.None);

        var message = Assert.Single(transport.Sent);
        Assert.Equal("Certificate expiring: www.example.com", message.Subject);
        var body = message.TextBody;
        Assert.Contains("Days left: 7", body);
        Assert.Contains("Owner team: web", body);
        Assert.Contains("By: notices-scheduler", body);
        Assert.Contains("At: 2026-11-25T09:30:00Z", body);
        Assert.Contains("https://ca.example.com/certificate-requests/11111111-2222-3333-4444-555555555555", body);
        Assert.DoesNotContain("{", body);
        Assert.Null(message.HtmlBody);
        Assert.Equal($"{delivery.Id}@example.com", message.MessageId);
    }

    [Fact]
    public async Task PartialRejectionIsDeliveredWithNote()
    {
        var transport = new FakeTransport(_ => [new SmtpRejection("gone@example.com", 550)]);

        var result = await Sender(transport).SendAsync(Delivery("pki@example.com", "gone@example.com"), Target, CancellationToken.None);

        Assert.Equal(new NotificationSendResult.Delivered("Rejected: gone@example.com"), result);
    }

    [Fact]
    public async Task AllRejected5xxIsPermanent()
    {
        var transport = new FakeTransport(_ => [new SmtpRejection("a@example.com", 550), new SmtpRejection("b@example.com", 553)]);

        var result = await Sender(transport).SendAsync(Delivery("a@example.com", "b@example.com"), Target, CancellationToken.None);

        Assert.IsType<NotificationSendResult.Permanent>(result);
    }

    [Fact]
    public async Task AllRejectedWithA4xxRetries()
    {
        var transport = new FakeTransport(_ => [new SmtpRejection("a@example.com", 550), new SmtpRejection("b@example.com", 450)]);

        var result = await Sender(transport).SendAsync(Delivery("a@example.com", "b@example.com"), Target, CancellationToken.None);

        Assert.IsType<NotificationSendResult.Retry>(result);
    }

    [Fact]
    public async Task TlsAndStartTlsFailuresRetryInsteadOfEscaping()
    {
        var tls = new FakeTransport(_ => throw new MailKit.Security.SslHandshakeException("certificate not trusted"));
        var noStartTls = new FakeTransport(_ => throw new NotSupportedException("The SMTP server does not support STARTTLS."));

        Assert.IsType<NotificationSendResult.Retry>(await Sender(tls).SendAsync(Delivery("a@example.com"), Target, CancellationToken.None));
        Assert.IsType<NotificationSendResult.Retry>(await Sender(noStartTls).SendAsync(Delivery("a@example.com"), Target, CancellationToken.None));
    }

    [Fact]
    public async Task AStoredRecipientThatDoesNotParseIsPermanent()
    {
        var result = await Sender(new FakeTransport(None)).SendAsync(Delivery("not an address"), Target, CancellationToken.None);

        Assert.IsType<NotificationSendResult.Permanent>(result);
    }

    [Fact]
    public async Task RejectedAddressesAreStoredButNeverInTheLogText()
    {
        var partial = new FakeTransport(_ => [new SmtpRejection("gone@example.com", 550), new SmtpRejection("b@example.com", 550)]);
        var command = new FakeTransport(_ => throw new SmtpCommandException(SmtpErrorCode.RecipientNotAccepted, SmtpStatusCode.MailboxUnavailable, "<gone@example.com>: no such user"));

        var all = Assert.IsType<NotificationSendResult.Permanent>(
            await Sender(partial).SendAsync(Delivery("gone@example.com", "b@example.com"), Target, CancellationToken.None));
        var refused = Assert.IsType<NotificationSendResult.Permanent>(
            await Sender(command).SendAsync(Delivery("gone@example.com"), Target, CancellationToken.None));

        Assert.Contains("gone@example.com", all.Reason);
        Assert.DoesNotContain("@", all.LogReason);
        Assert.DoesNotContain("@", refused.LogReason);
    }

    [Fact]
    public async Task ALineBreakInTheResourceNameCannotAddAHeader()
    {
        var transport = new FakeTransport(None);
        var delivery = Delivery("pki@example.com");
        delivery = new NotificationDelivery
        {
            Id = delivery.Id, Channel = delivery.Channel, EventType = delivery.EventType, ResolvedRecipients = delivery.ResolvedRecipients,
            // JSON-escaped, as a real payload carries a CR LF taken from a client-supplied common name.
            Payload = delivery.Payload.Replace("www.example.com", "www.example.com\\r\\nBcc: evil@example.net")
        };

        await Sender(transport).SendAsync(delivery, Target, CancellationToken.None);

        using var written = new MemoryStream();
        Assert.Single(transport.Sent).WriteTo(written, TestContext.Current.CancellationToken);
        written.Position = 0;
        var reloaded = MimeMessage.Load(written, TestContext.Current.CancellationToken);
        Assert.Equal(["pki@example.com"], reloaded.Bcc.Mailboxes.Select(m => m.Address));
        Assert.DoesNotContain(reloaded.Headers, h => h.Value.Contains("evil@example.net", StringComparison.Ordinal) && h.Id != HeaderId.Subject);
        Assert.Contains("evil@example.net", reloaded.Subject);
    }

    [Fact]
    public async Task A5xxCommandFailureIsPermanentAndA4xxRetries()
    {
        var permanent = new FakeTransport(_ => throw new SmtpCommandException(SmtpErrorCode.MessageNotAccepted, SmtpStatusCode.TransactionFailed, "no"));
        var transient = new FakeTransport(_ => throw new SmtpCommandException(SmtpErrorCode.MessageNotAccepted, SmtpStatusCode.MailboxBusy, "busy"));
        var down = new FakeTransport(_ => throw new IOException("connection refused"));

        Assert.IsType<NotificationSendResult.Permanent>(await Sender(permanent).SendAsync(Delivery("a@example.com"), Target, CancellationToken.None));
        Assert.IsType<NotificationSendResult.Retry>(await Sender(transient).SendAsync(Delivery("a@example.com"), Target, CancellationToken.None));
        Assert.Equal(new NotificationSendResult.Retry("connection refused", null, "IOException"),
            await Sender(down).SendAsync(Delivery("a@example.com"), Target, CancellationToken.None));
    }
}
