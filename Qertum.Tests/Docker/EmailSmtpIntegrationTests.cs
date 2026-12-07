using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Qertum.QueueConsumer;
using Qertum.Services;
using Qertum.Tests.IdpInterop;
using Qertum.Tests.Notifications;
using Qertum.Tests.Policies;

namespace Qertum.Tests.Docker;

/// <summary>
/// The email channel end to end against a real SMTP server (Mailpit, which captures instead of relaying): a Notice
/// event is enqueued for a subscription with an email target that includes the certificate contact, then sent with
/// the real MailKit transport.
/// </summary>
public sealed class EmailSmtpIntegrationTests
{
    // Mailpit v1.34.0, multi-arch index.
    private const string Image = "axllent/mailpit@sha256:23a2ef85bc50853ab3093645d1d64679afd8887e89da5e48a88940c172591a4e";

    [Fact]
    public async Task ANoticeReachesTheRecipientsAndTheCertificateContactAsBcc()
    {
        var ct = TestContext.Current.CancellationToken;
        Assert.SkipUnless(await DockerContainer.IsAvailableAsync(), "Docker is not available.");
        var smtpPort = DockerContainer.FreePort();
        var apiPort = DockerContainer.FreePort();
        await using var mailpit = await DockerContainer.StartAsync("qertum-mailpit",
            ["-p", $"{smtpPort}:1025", "-p", $"{apiPort}:8025", Image]);
        using var api = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{apiPort}/") };
        await WaitUntilUpAsync(api, ct);

        var smtp = new SmtpOptions
        {
            Host = "127.0.0.1", Port = smtpPort, Security = SmtpSecurity.None, FromAddress = "qertum@example.com", FromName = "Qertum CA"
        };
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var (_, target) = await NotificationSeed.EmailSubscriptionAsync(harness.Db, WebhookEventFamily.Notice,
            ["pki@example.com"], includeContact: true, ct: ct);
        var notifications = new NotificationService(harness.Db, harness.Audit, NullLogger<NotificationService>.Instance,
            [new WebhookNotificationChannel(), new EmailNotificationChannel(Options.Create(smtp))]);
        await notifications.EnqueueEventOrThrowAsync(new WebhookEvent(WellKnownWebhookEvents.CertificateExpiring, Guid.NewGuid(),
            "www.example.com", PerformedBy: "notices-scheduler",
            Fields: new Dictionary<string, string?> { ["daysLeft"] = "7", ["contactEmail"] = "owner@example.com" }), ct);
        var delivery = await harness.Db.NotificationDeliveries.SingleAsync(ct);

        var sender = new EmailSender(new MailKitSmtpTransport(), Options.Create(smtp), Options.Create(new NotificationsOptions()),
            NullLogger<EmailSender>.Instance);
        var result = await sender.SendAsync(delivery, target, ct);

        Assert.Equal(new NotificationSendResult.Delivered(), result);
        using var list = JsonDocument.Parse(await api.GetStringAsync("api/v1/messages", ct));
        var summary = Assert.Single(list.RootElement.GetProperty("messages").EnumerateArray());
        Assert.Equal("Certificate expiring: www.example.com", summary.GetProperty("Subject").GetString());
        Assert.Equal(["owner@example.com", "pki@example.com"],
            summary.GetProperty("Bcc").EnumerateArray().Select(a => a.GetProperty("Address").GetString()).Order());
        Assert.Equal(["qertum@example.com"], summary.GetProperty("To").EnumerateArray().Select(a => a.GetProperty("Address").GetString()));
        using var message = JsonDocument.Parse(await api.GetStringAsync($"api/v1/message/{summary.GetProperty("ID").GetString()}", ct));
        var text = message.RootElement.GetProperty("Text").GetString();
        Assert.Contains("Days left: 7", text);
        Assert.Contains("By: notices-scheduler", text);
    }

    private static async Task WaitUntilUpAsync(HttpClient api, CancellationToken ct)
    {
        var deadline = DateTime.UtcNow.AddSeconds(60);
        while (true)
        {
            try
            {
                using var response = await api.GetAsync("api/v1/info", ct);
                if (response.IsSuccessStatusCode) return;
            }
            catch (HttpRequestException) when (DateTime.UtcNow < deadline)
            {
            }

            if (DateTime.UtcNow >= deadline) throw new TimeoutException("Mailpit did not start.");
            await Task.Delay(250, ct);
        }
    }
}
