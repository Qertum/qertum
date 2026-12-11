using Qertum.Services;

namespace Qertum.Tests.Notifications;

/// <summary>Seeds notification subscriptions directly into a test database.</summary>
internal static class NotificationSeed
{
    public static async Task<(NotificationSubscription Subscription, WebhookTarget Target)> WebhookSubscriptionAsync(
        CertificateRequestDbContext db, WebhookEventFamily family, string url, string eventsJson = "[]",
        string? secret = null, bool subscriptionEnabled = true, bool targetEnabled = true, CancellationToken ct = default)
    {
        var target = new WebhookTarget { Url = url, Secret = secret, IsEnabled = targetEnabled };
        var subscription = await AddAsync(db, family, eventsJson, subscriptionEnabled, target, ct);
        return (subscription, target);
    }

    public static async Task<(NotificationSubscription Subscription, EmailTarget Target)> EmailSubscriptionAsync(
        CertificateRequestDbContext db, WebhookEventFamily family, List<string> recipients, string eventsJson = "[]",
        bool includeContact = false, bool subscriptionEnabled = true, bool targetEnabled = true, CancellationToken ct = default)
    {
        var target = new EmailTarget { Recipients = recipients, IncludeCertificateContact = includeContact, IsEnabled = targetEnabled };
        var subscription = await AddAsync(db, family, eventsJson, subscriptionEnabled, target, ct);
        return (subscription, target);
    }

    public static async Task<(NotificationSubscription Subscription, SlackTarget Target)> SlackSubscriptionAsync(
        CertificateRequestDbContext db, WebhookEventFamily family, string url, string eventsJson = "[]",
        bool subscriptionEnabled = true, bool targetEnabled = true, CancellationToken ct = default)
    {
        var target = new SlackTarget { Url = url, IsEnabled = targetEnabled };
        var subscription = await AddAsync(db, family, eventsJson, subscriptionEnabled, target, ct);
        return (subscription, target);
    }

    /// <summary>Adds one more webhook target to an existing subscription.</summary>
    public static async Task<WebhookTarget> AddWebhookTargetAsync(CertificateRequestDbContext db,
        NotificationSubscription subscription, string url, CancellationToken ct, bool isEnabled = true)
    {
        var target = new WebhookTarget
        {
            Id = new NotificationTargetId(Guid.NewGuid()), SubscriptionId = subscription.Id, Url = url, IsEnabled = isEnabled,
            CreatedAtUtc = DateTime.UtcNow, UpdatedAtUtc = DateTime.UtcNow
        };
        db.NotificationTargets.Add(target);
        await db.SaveChangesAsync(ct);
        db.ChangeTracker.Clear();
        return target;
    }

    /// <summary>A pending delivery for <paramref name="target"/>, due now; not saved.</summary>
    public static NotificationDelivery Delivery(NotificationSubscription subscription, NotificationTarget target,
        string eventType = "Issued", string payload = "{}", string? resolvedUrl = null) => new()
    {
        Id = Guid.NewGuid(),
        SubscriptionId = subscription.Id,
        TargetId = target.Id,
        Channel = target.Channel,
        EventType = eventType,
        Payload = payload,
        ResolvedUrl = resolvedUrl,
        Status = "Pending",
        NextAttemptAfterUtc = DateTime.UtcNow,
        CreatedAtUtc = DateTime.UtcNow
    };

    private static async Task<NotificationSubscription> AddAsync(CertificateRequestDbContext db, WebhookEventFamily family,
        string eventsJson, bool enabled, NotificationTarget target, CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        var subscription = new NotificationSubscription
        {
            Id = new NotificationSubscriptionId(Guid.NewGuid()),
            Name = $"sub-{family}",
            Family = family,
            EventsJson = eventsJson,
            IsEnabled = enabled,
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };
        target.Id = new NotificationTargetId(Guid.NewGuid());
        target.SubscriptionId = subscription.Id;
        target.CreatedAtUtc = now;
        target.UpdatedAtUtc = now;
        subscription.Targets.Add(target);
        db.NotificationSubscriptions.Add(subscription);
        await db.SaveChangesAsync(ct);
        db.ChangeTracker.Clear();
        return subscription;
    }
}
