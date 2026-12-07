using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Qertum.QueueConsumer;
using Qertum.Services;
using Qertum.Tests.Policies;

namespace Qertum.Tests.Notifications;

public sealed class NotificationDeliveryRetentionTests
{
    private static readonly DateTime Now = new(2026, 11, 25, 12, 0, 0, DateTimeKind.Utc);

    private static async Task<Guid> SeedAsync(PolicyTestDb harness, NotificationSubscription subscription, NotificationTarget target,
        string status, DateTime createdAtUtc, CancellationToken ct)
    {
        var id = Guid.NewGuid();
        harness.Db.NotificationDeliveries.Add(new NotificationDelivery
        {
            Id = id, SubscriptionId = subscription.Id, TargetId = target.Id, Channel = target.Channel, EventType = "Issued",
            Payload = "{}", Status = status, NextAttemptAfterUtc = createdAtUtc, CreatedAtUtc = createdAtUtc
        });
        await harness.Db.SaveChangesAsync(ct);
        return id;
    }

    private static NotificationDeliveryRetentionJobHandler Handler(PolicyTestDb harness, int days = 90) =>
        new(harness.Db, Options.Create(new NotificationsOptions { DeliveryRetentionDays = days }), new FakeTimeProvider(Now),
            NullLogger<NotificationDeliveryRetentionJobHandler>.Instance);

    [Fact]
    public async Task DeletesFinishedRowsOlderThanRetentionAndKeepsPendingAndRecentOnes()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var (subscription, target) = await NotificationSeed.WebhookSubscriptionAsync(harness.Db, WebhookEventFamily.CertificateRequest,
            "https://hooks.example.com/", ct: ct);
        await SeedAsync(harness, subscription, target, "Delivered", Now.AddDays(-91), ct);
        await SeedAsync(harness, subscription, target, "Failed", Now.AddDays(-91), ct);
        var oldPending = await SeedAsync(harness, subscription, target, "Pending", Now.AddDays(-400), ct);
        var recentDelivered = await SeedAsync(harness, subscription, target, "Delivered", Now.AddDays(-89), ct);

        var result = await Handler(harness).HandleAsync(null!, ct);

        Assert.Equal("deleted=2", result);
        var left = await harness.Db.NotificationDeliveries.Select(d => d.Id).ToListAsync(ct);
        Assert.Equal(new[] { oldPending, recentDelivered }.Order(), left.Order());
    }
}
