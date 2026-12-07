using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Qertum.Services;
using Qertum.Tests.Policies;

namespace Qertum.Tests.Notifications;

public sealed class NotificationSchemaTests
{
    [Fact]
    public async Task FamilyAndChannelRoundTripAsStrings()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        await NotificationSeed.EmailSubscriptionAsync(harness.Db, WebhookEventFamily.Notice, ["pki@example.test"], ct: ct);

        var stored = await harness.Db.NotificationSubscriptions.Include(s => s.Targets).SingleAsync(ct);
        Assert.Equal(WebhookEventFamily.Notice, stored.Family);
        Assert.IsType<EmailTarget>(Assert.Single(stored.Targets));

        Assert.Equal("Notice", await harness.Db.Database
            .SqlQuery<string>($"SELECT Family AS Value FROM NotificationSubscriptions").SingleAsync(ct));
        Assert.Equal("Email", await harness.Db.Database
            .SqlQuery<string>($"SELECT Channel AS Value FROM NotificationTargets").SingleAsync(ct));
    }

    [Fact]
    public async Task RecipientsRoundTrip()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        await NotificationSeed.EmailSubscriptionAsync(harness.Db, WebhookEventFamily.Issuer,
            ["a@example.test", "b@example.test"], ct: ct);

        var target = await harness.Db.NotificationTargets.OfType<EmailTarget>().SingleAsync(ct);
        Assert.Equal(["a@example.test", "b@example.test"], target.Recipients);
    }

    [Fact]
    public async Task ResolvedRecipientsIsOptional()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var (subscription, target) = await NotificationSeed.WebhookSubscriptionAsync(
            harness.Db, WebhookEventFamily.CertificateRequest, "https://hook.invalid/h", ct: ct);
        harness.Db.NotificationDeliveries.Add(NotificationSeed.Delivery(subscription, target));
        await harness.Db.SaveChangesAsync(ct);
        harness.Db.ChangeTracker.Clear();

        var stored = await harness.Db.NotificationDeliveries.SingleAsync(ct);
        Assert.Null(stored.ResolvedRecipients);
        Assert.Null(stored.ResolvedUrl);
        Assert.Equal(NotificationChannelKind.Webhook, stored.Channel);
    }

    [Fact]
    public async Task DeletingASubscriptionRemovesTargetsAndDeliveries()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var (subscription, target) = await NotificationSeed.WebhookSubscriptionAsync(
            harness.Db, WebhookEventFamily.CertificateRequest, "https://hook.invalid/h", ct: ct);
        harness.Db.NotificationDeliveries.Add(NotificationSeed.Delivery(subscription, target));
        await harness.Db.SaveChangesAsync(ct);

        await harness.Db.NotificationSubscriptions.Where(s => s.Id == subscription.Id).ExecuteDeleteAsync(ct);

        Assert.Empty(await harness.Db.NotificationTargets.ToListAsync(ct));
        Assert.Empty(await harness.Db.NotificationDeliveries.ToListAsync(ct));
    }

    [Fact]
    public void TargetJsonCarriesChannelDiscriminatorAndNoSecret()
    {
        NotificationTarget target = new WebhookTarget { Url = "https://hook.invalid/h", Secret = "s3cret" };

        var json = JsonSerializer.Serialize(target, ApiJsonContext.Default.NotificationTarget);

        Assert.Contains("\"channel\":\"Webhook\"", json);
        Assert.Contains("\"hasSecret\":true", json);
        Assert.DoesNotContain("s3cret", json);
    }
}
