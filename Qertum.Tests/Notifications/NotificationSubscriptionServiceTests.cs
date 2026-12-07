using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Qertum.Services;
using Qertum.Tests.Policies;

namespace Qertum.Tests.Notifications;

public sealed class NotificationSubscriptionServiceTests
{
    internal sealed class FakeEmailChannel(bool available) : INotificationChannel
    {
        public NotificationChannelKind Kind => NotificationChannelKind.Email;

        public NotificationChannelStatus GetStatus() =>
            new(Kind, available, available ? null : "Email notifications are not configured on this server.");

        public NotificationResolvedTarget Resolve(NotificationTarget target, IReadOnlyDictionary<string, string?> placeholders) =>
            new(null, ((EmailTarget)target).Recipients);
    }

    internal static NotificationService Service(PolicyTestDb harness, bool emailAvailable = true) =>
        new(harness.Db, harness.Audit, NullLogger<NotificationService>.Instance,
            [new WebhookNotificationChannel(), new FakeEmailChannel(emailAvailable)]);

    private static SaveNotificationSubscriptionRequest Request(WebhookEventFamily family, params SaveNotificationTargetRequest[] targets) =>
        new() { Name = "pki", Family = family, Targets = [.. targets] };

    private static async Task<NotificationSubscription> ReloadAsync(PolicyTestDb harness, NotificationSubscriptionId id, CancellationToken ct)
    {
        harness.Db.ChangeTracker.Clear();
        return await harness.Db.NotificationSubscriptions.Include(s => s.Targets).SingleAsync(s => s.Id == id, ct);
    }

    [Fact]
    public async Task CreateWritesAuditWithoutSecretsOrAddresses()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);

        var created = await Service(harness).CreateAsync(Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Url = "https://hooks.example.test/x", Secret = "s3cret" },
            new SaveEmailTargetRequest { Recipients = ["pki@example.test"] }), "alice", ct);

        var stored = await ReloadAsync(harness, created.Id, ct);
        Assert.Equal(2, stored.Targets.Count);
        Assert.Equal("s3cret", stored.Targets.OfType<WebhookTarget>().Single().Secret);
        var audit = Assert.Single(harness.Audit.Entries);
        Assert.Equal("NotificationSubscriptionCreated", audit.Action);
        Assert.Equal("alice", audit.PerformedBy);
        Assert.Equal(created.Id.Value, audit.ResourceId);
        Assert.Equal("pki", audit.ResourceName);
        Assert.Contains("family=Issuer", audit.Detail);
        Assert.Contains("webhook:hooks.example.test", audit.Detail);
        Assert.Contains("email:1 recipients", audit.Detail);
        Assert.DoesNotContain("s3cret", audit.Detail);
        Assert.DoesNotContain("pki@example.test", audit.Detail);
    }

    [Fact]
    public async Task UpdateAddsChangesAndRemovesTargetsInOneSave()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var service = Service(harness);
        var created = await service.CreateAsync(Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Url = "https://a.example.test/" },
            new SaveWebhookTargetRequest { Url = "https://b.example.test/" }), "alice", ct);
        var a = created.Targets.OfType<WebhookTarget>().Single(t => t.Url.Contains("//a."));

        var updated = await service.UpdateAsync(created.Id, Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Id = a.Id.Value, Url = "https://a2.example.test/" },
            new SaveEmailTargetRequest { Recipients = ["ops@example.test"] }), "bob", ct);

        Assert.NotNull(updated);
        var stored = await ReloadAsync(harness, created.Id, ct);
        Assert.Equal(2, stored.Targets.Count);
        Assert.Equal("https://a2.example.test/", Assert.IsType<WebhookTarget>(stored.Targets.Single(t => t.Id == a.Id)).Url);
        Assert.Equal(["ops@example.test"], stored.Targets.OfType<EmailTarget>().Single().Recipients);
        Assert.Equal("NotificationSubscriptionUpdated", harness.Audit.Entries[^1].Action);
        Assert.Equal("bob", harness.Audit.Entries[^1].PerformedBy);
    }

    [Fact]
    public async Task UpdateOfAnUnknownSubscriptionReturnsNull()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);

        var result = await Service(harness).UpdateAsync(new NotificationSubscriptionId(Guid.NewGuid()),
            Request(WebhookEventFamily.Issuer, new SaveWebhookTargetRequest { Url = "https://a.example.test/" }), "bob", ct);

        Assert.Null(result);
        Assert.Empty(harness.Audit.Entries);
    }

    [Fact]
    public async Task NullSecretKeepsAndEmptySecretClears()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var service = Service(harness);
        var created = await service.CreateAsync(Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Url = "https://a.example.test/", Secret = "s3cret" }), "alice", ct);
        var id = created.Targets[0].Id.Value;

        await service.UpdateAsync(created.Id, Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Id = id, Url = "https://a.example.test/", Secret = null }), "alice", ct);
        Assert.Equal("s3cret", ((WebhookTarget)(await ReloadAsync(harness, created.Id, ct)).Targets[0]).Secret);

        await service.UpdateAsync(created.Id, Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Id = id, Url = "https://a.example.test/", Secret = "" }), "alice", ct);
        Assert.Null(((WebhookTarget)(await ReloadAsync(harness, created.Id, ct)).Targets[0]).Secret);
    }

    [Fact]
    public async Task DeleteWritesAudit()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var service = Service(harness);
        var created = await service.CreateAsync(Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Url = "https://a.example.test/" }), "alice", ct);

        Assert.True(await service.DeleteAsync(created.Id, "carol", ct));
        Assert.False(await service.DeleteAsync(created.Id, "carol", ct));

        Assert.Empty(await harness.Db.NotificationSubscriptions.ToListAsync(ct));
        var audit = harness.Audit.Entries[^1];
        Assert.Equal("NotificationSubscriptionDeleted", audit.Action);
        Assert.Equal("carol", audit.PerformedBy);
        Assert.Equal(2, harness.Audit.Entries.Count);
    }

    [Fact]
    public async Task UpdateWithoutTargetsChangesOnlyTheSubscriptionFields()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var service = Service(harness);
        var created = await service.CreateAsync(Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Url = "https://a.example.test/", Secret = "s3cret" }), "alice", ct);

        await service.UpdateAsync(created.Id, new SaveNotificationSubscriptionRequest
        {
            Name = "renamed", Family = WebhookEventFamily.Issuer, IsEnabled = false, Targets = null
        }, "bob", ct);

        var stored = await ReloadAsync(harness, created.Id, ct);
        Assert.Equal(("renamed", false), (stored.Name, stored.IsEnabled));
        var target = Assert.IsType<WebhookTarget>(Assert.Single(stored.Targets));
        Assert.Equal((created.Targets[0].Id, "s3cret"), (target.Id, target.Secret));
    }

    [Fact]
    public async Task ASubscriptionMayStartWithoutTargets()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);

        var created = await Service(harness).CreateAsync(new SaveNotificationSubscriptionRequest
        {
            Name = "later", Family = WebhookEventFamily.Issuer, Targets = null
        }, "alice", ct);

        Assert.Empty((await ReloadAsync(harness, created.Id, ct)).Targets);
        Assert.Contains("targets=", harness.Audit.Entries[^1].Detail);
    }

    [Fact]
    public async Task AddTargetAppendsAndAudits()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var service = Service(harness);
        var created = await service.CreateAsync(Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Url = "https://a.example.test/" }), "alice", ct);

        var added = await service.AddTargetAsync(created.Id,
            new SaveEmailTargetRequest { Recipients = ["pki@example.test"] }, "bob", ct);

        Assert.IsType<EmailTarget>(added);
        var stored = await ReloadAsync(harness, created.Id, ct);
        Assert.Equal(2, stored.Targets.Count);
        var audit = harness.Audit.Entries[^1];
        Assert.Equal(("NotificationSubscriptionUpdated", "bob"), (audit.Action, audit.PerformedBy));
        Assert.Contains($"added target {added!.Id}", audit.Detail);
        Assert.DoesNotContain("pki@example.test", audit.Detail);
        Assert.Null(await service.AddTargetAsync(new NotificationSubscriptionId(Guid.NewGuid()),
            new SaveWebhookTargetRequest { Url = "https://b.example.test/" }, "bob", ct));
    }

    [Fact]
    public async Task UpdateTargetChangesOnlyThatTargetAndKeepsItsSecret()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var service = Service(harness);
        var created = await service.CreateAsync(Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Url = "https://a.example.test/", Secret = "s3cret" },
            new SaveEmailTargetRequest { Recipients = ["pki@example.test"] }), "alice", ct);
        var webhook = created.Targets.OfType<WebhookTarget>().Single();

        var updated = await service.UpdateTargetAsync(created.Id, webhook.Id,
            new SaveWebhookTargetRequest { Url = "https://a2.example.test/", IsEnabled = false }, "bob", ct);

        Assert.NotNull(updated);
        var stored = await ReloadAsync(harness, created.Id, ct);
        var target = stored.Targets.OfType<WebhookTarget>().Single();
        Assert.Equal(("https://a2.example.test/", "s3cret", false), (target.Url, target.Secret, target.IsEnabled));
        Assert.Equal(["pki@example.test"], stored.Targets.OfType<EmailTarget>().Single().Recipients);
        Assert.Null(await service.UpdateTargetAsync(created.Id, new NotificationTargetId(Guid.NewGuid()),
            new SaveWebhookTargetRequest { Url = "https://x.example.test/" }, "bob", ct));
    }

    [Fact]
    public async Task RemoveTargetDeletesItAndItsDeliveries()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var service = Service(harness);
        var created = await service.CreateAsync(Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Url = "https://a.example.test/" },
            new SaveWebhookTargetRequest { Url = "https://b.example.test/" }), "alice", ct);
        await service.SendTestAsync(created.Id, null, "alice", ct);
        var removed = created.Targets[0].Id;

        Assert.True(await service.RemoveTargetAsync(created.Id, removed, "bob", ct));
        Assert.False(await service.RemoveTargetAsync(created.Id, removed, "bob", ct));

        harness.Db.ChangeTracker.Clear();
        Assert.Single(await harness.Db.NotificationTargets.ToListAsync(ct));
        Assert.DoesNotContain(await harness.Db.NotificationDeliveries.ToListAsync(ct), d => d.TargetId == removed);
        Assert.Contains($"removed target {removed}", harness.Audit.Entries[^1].Detail);
    }

    [Fact]
    public async Task SendTestQueuesOneRowPerEnabledTargetOnlyForThatSubscription()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var service = Service(harness);
        var tested = await service.CreateAsync(Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Url = "https://a.example.test/" },
            new SaveEmailTargetRequest { Recipients = ["ops@example.test"] },
            new SaveWebhookTargetRequest { Url = "https://off.example.test/", IsEnabled = false }), "alice", ct);
        await service.CreateAsync(Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Url = "https://other.example.test/" }), "alice", ct);

        var queued = await service.SendTestAsync(tested.Id, null, "alice", ct);

        Assert.Equal(2, queued);
        var rows = await harness.Db.NotificationDeliveries.ToListAsync(ct);
        Assert.Equal(2, rows.Count);
        Assert.All(rows, r => Assert.Equal(tested.Id, r.SubscriptionId));
        Assert.Equal(["ops@example.test"], Assert.Single(rows, r => r.Channel == NotificationChannelKind.Email).ResolvedRecipients);
        using var body = JsonDocument.Parse(rows[0].Payload);
        Assert.Equal("Test notification", body.RootElement.GetProperty("detail").GetString());
        Assert.Equal("Issuer", body.RootElement.GetProperty("family").GetString());
    }

    [Fact]
    public async Task SendTestToOneTarget()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var service = Service(harness);
        var tested = await service.CreateAsync(Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Url = "https://a.example.test/" },
            new SaveWebhookTargetRequest { Url = "https://b.example.test/" }), "alice", ct);
        var b = tested.Targets.Single(t => ((WebhookTarget)t).Url.Contains("//b."));

        Assert.Equal(1, await service.SendTestAsync(tested.Id, b.Id, "alice", ct));

        Assert.Equal(b.Id, (await harness.Db.NotificationDeliveries.SingleAsync(ct)).TargetId);
    }

    [Fact]
    public async Task SendTestWritesAudit()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var service = Service(harness);
        var tested = await service.CreateAsync(Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Url = "https://a.example.test/" }), "alice", ct);

        await service.SendTestAsync(tested.Id, tested.Targets[0].Id, "dave", ct);

        var audit = harness.Audit.Entries[^1];
        Assert.Equal("NotificationTestSent", audit.Action);
        Assert.Equal("dave", audit.PerformedBy);
        Assert.Contains($"target={tested.Targets[0].Id}", audit.Detail);
    }

    [Fact]
    public async Task SendTestToAnUnknownSubscriptionQueuesNothing()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);

        Assert.Equal(0, await Service(harness).SendTestAsync(new NotificationSubscriptionId(Guid.NewGuid()), null, "dave", ct));
        Assert.Empty(harness.Audit.Entries);
    }
}
