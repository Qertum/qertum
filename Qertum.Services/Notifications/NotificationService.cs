using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Qertum.Services;

/// <summary>
/// The notification service: subscriptions and their targets (every change audited), matching an event to
/// subscriptions, and the outbox. Channels plug in through <see cref="INotificationChannel"/>.
/// </summary>
internal sealed class NotificationService(
    CertificateRequestDbContext dbContext,
    IAuditLogService auditLog,
    ILogger<NotificationService> logger,
    IEnumerable<INotificationChannel>? channels = null,
    TimeProvider? timeProvider = null) : INotificationService
{
    /// <summary>The <c>detail</c> of a test send's event body.</summary>
    internal const string TestDetail = "Test notification";

    private const int MaxDeliveryPage = 200;

    // Optional so tests that construct the service directly get the webhook channel, which needs nothing.
    private readonly Dictionary<NotificationChannelKind, INotificationChannel> _channels =
        (channels ?? [new WebhookNotificationChannel()]).ToDictionary(c => c.Kind);

    // Time is read through TimeProvider so expiry and scheduling can be tested with a fake clock;
    // optional so code that constructs this directly keeps compiling.
    private readonly TimeProvider _clock = timeProvider ?? TimeProvider.System;

    private static readonly JsonSerializerOptions JsonWeb = new(JsonSerializerDefaults.Web);

    public async Task<IReadOnlyList<NotificationSubscription>> GetAllAsync(NotificationChannelKind? channel = null,
        CancellationToken cancellationToken = default)
    {
        var query = dbContext.NotificationSubscriptions.AsNoTracking().Include(s => s.Targets).AsQueryable();
        if (channel is { } kind)
            query = query.Where(s => s.Targets.Any(t => t.Channel == kind));
        return await query.OrderBy(s => s.Name).ToListAsync(cancellationToken);
    }

    public Task<NotificationSubscription?> GetByIdAsync(NotificationSubscriptionId id, CancellationToken cancellationToken = default) =>
        dbContext.NotificationSubscriptions.AsNoTracking().Include(s => s.Targets)
            .SingleOrDefaultAsync(s => s.Id == id, cancellationToken);

    public async Task<NotificationSubscription> CreateAsync(SaveNotificationSubscriptionRequest request, string performedBy,
        CancellationToken cancellationToken = default)
    {
        var now = _clock.GetUtcNow().UtcDateTime;
        var subscription = new NotificationSubscription
        {
            Id = new NotificationSubscriptionId(Guid.NewGuid()),
            Name = request.Name,
            Family = request.Family,
            EventsJson = request.EventsJson,
            IsEnabled = request.IsEnabled,
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };
        foreach (var target in request.Targets ?? [])
            subscription.Targets.Add(NewTarget(target, subscription.Id, now));

        dbContext.NotificationSubscriptions.Add(subscription);
        await dbContext.SaveChangesAsync(cancellationToken);
        await auditLog.LogAsync("NotificationSubscriptionCreated", performedBy, subscription.Id.Value, subscription.Name,
            Describe(subscription), cancellationToken);
        return subscription;
    }

    public async Task<NotificationSubscription?> UpdateAsync(NotificationSubscriptionId id, SaveNotificationSubscriptionRequest request,
        string performedBy, CancellationToken cancellationToken = default)
    {
        var existing = await dbContext.NotificationSubscriptions.Include(s => s.Targets)
            .SingleOrDefaultAsync(s => s.Id == id, cancellationToken);
        if (existing is null) return null;

        var now = _clock.GetUtcNow().UtcDateTime;
        existing.Name = request.Name;
        existing.Family = request.Family;
        existing.EventsJson = request.EventsJson;
        existing.IsEnabled = request.IsEnabled;
        existing.UpdatedAtUtc = now;

        // Without a target list only the subscription's own fields change (the per-target routes manage targets).
        if (request.Targets is { } wanted)
            ReplaceTargets(existing, wanted, now);

        await dbContext.SaveChangesAsync(cancellationToken);
        await auditLog.LogAsync("NotificationSubscriptionUpdated", performedBy, existing.Id.Value, existing.Name,
            Describe(existing), cancellationToken);
        return existing;
    }

    public async Task<NotificationTarget?> AddTargetAsync(NotificationSubscriptionId id, SaveNotificationTargetRequest request,
        string performedBy, CancellationToken cancellationToken = default)
    {
        var subscription = await dbContext.NotificationSubscriptions.Include(s => s.Targets)
            .SingleOrDefaultAsync(s => s.Id == id, cancellationToken);
        if (subscription is null) return null;

        var now = _clock.GetUtcNow().UtcDateTime;
        var target = NewTarget(request, subscription.Id, now);
        subscription.Targets.Add(target);
        subscription.UpdatedAtUtc = now;
        await dbContext.SaveChangesAsync(cancellationToken);
        await AuditTargetChangeAsync(subscription, $"added target {target.Id}", performedBy, cancellationToken);
        return target;
    }

    public async Task<NotificationTarget?> UpdateTargetAsync(NotificationSubscriptionId id, NotificationTargetId targetId,
        SaveNotificationTargetRequest request, string performedBy, CancellationToken cancellationToken = default)
    {
        var subscription = await dbContext.NotificationSubscriptions.Include(s => s.Targets)
            .SingleOrDefaultAsync(s => s.Id == id, cancellationToken);
        var target = subscription?.Targets.FirstOrDefault(t => t.Id == targetId);
        if (subscription is null || target is null) return null;
        if (target.Channel != request.Channel)
            throw new ArgumentException("A target's channel cannot change; remove it and add another.", nameof(request));

        var now = _clock.GetUtcNow().UtcDateTime;
        Apply(target, request, now);
        subscription.UpdatedAtUtc = now;
        await dbContext.SaveChangesAsync(cancellationToken);
        await AuditTargetChangeAsync(subscription, $"changed target {target.Id}", performedBy, cancellationToken);
        return target;
    }

    public async Task<bool> RemoveTargetAsync(NotificationSubscriptionId id, NotificationTargetId targetId, string performedBy,
        CancellationToken cancellationToken = default)
    {
        var subscription = await dbContext.NotificationSubscriptions.Include(s => s.Targets)
            .SingleOrDefaultAsync(s => s.Id == id, cancellationToken);
        var target = subscription?.Targets.FirstOrDefault(t => t.Id == targetId);
        if (subscription is null || target is null) return false;

        // Removing a target from the collection deletes it; the database cascades to its deliveries.
        subscription.Targets.Remove(target);
        subscription.UpdatedAtUtc = _clock.GetUtcNow().UtcDateTime;
        await dbContext.SaveChangesAsync(cancellationToken);
        await AuditTargetChangeAsync(subscription, $"removed target {targetId}", performedBy, cancellationToken);
        return true;
    }

    private Task AuditTargetChangeAsync(NotificationSubscription subscription, string change, string performedBy,
        CancellationToken cancellationToken) =>
        auditLog.LogAsync("NotificationSubscriptionUpdated", performedBy, subscription.Id.Value, subscription.Name,
            $"{Describe(subscription)}; {change}", cancellationToken);

    public async Task<bool> DeleteAsync(NotificationSubscriptionId id, string performedBy, CancellationToken cancellationToken = default)
    {
        var existing = await GetByIdAsync(id, cancellationToken);
        if (existing is null) return false;

        var rows = await dbContext.NotificationSubscriptions.Where(s => s.Id == id).ExecuteDeleteAsync(cancellationToken);
        if (rows == 0) return false;

        await auditLog.LogAsync("NotificationSubscriptionDeleted", performedBy, existing.Id.Value, existing.Name,
            Describe(existing), cancellationToken);
        return true;
    }

    public async Task<int> SendTestAsync(NotificationSubscriptionId id, NotificationTargetId? targetId, string performedBy,
        CancellationToken cancellationToken = default)
    {
        var subscription = await GetByIdAsync(id, cancellationToken);
        if (subscription is not { IsEnabled: true }) return 0;

        var targets = subscription.Targets.Where(t => t.IsEnabled && (targetId is null || t.Id == targetId)).ToList();
        if (targets.Count == 0) return 0;

        // A real event of the family (the first of the subscription's subset, if it narrows), so the receiver sees the
        // shape it will get; the detail marks it as a test.
        var subset = ReadSubset(subscription.EventsJson);
        var eventType = subset.Length > 0
            ? subset[0]
            : WellKnownWebhookEvents.EventsFor(subscription.Family).Order(StringComparer.Ordinal).First();
        var prepared = Prepare(new WebhookEvent(eventType, Detail: TestDetail, PerformedBy: performedBy), subscription.Family);

        var queued = AddDeliveries(subscription, targets, prepared, eventType);
        await dbContext.SaveChangesAsync(cancellationToken);
        var detail = Describe(subscription) + (targetId is { } one ? $"; target={one}" : string.Empty);
        await auditLog.LogAsync("NotificationTestSent", performedBy, subscription.Id.Value, subscription.Name, detail,
            cancellationToken);
        return queued;
    }

    public async Task<IReadOnlyList<NotificationDelivery>> GetDeliveriesAsync(NotificationSubscriptionId? subscriptionId,
        NotificationChannelKind? channel, int skip, int take, CancellationToken cancellationToken = default)
    {
        var query = dbContext.NotificationDeliveries.AsNoTracking();
        if (subscriptionId is { } sid) query = query.Where(d => d.SubscriptionId == sid);
        if (channel is { } kind) query = query.Where(d => d.Channel == kind);
        return await query.OrderByDescending(d => d.CreatedAtUtc)
            .Skip(Math.Max(skip, 0)).Take(Math.Clamp(take, 1, MaxDeliveryPage))
            .ToListAsync(cancellationToken);
    }

    public async Task EnqueueEventAsync(WebhookEvent webhookEvent, CancellationToken cancellationToken = default)
    {
        try
        {
            await EnqueueCoreAsync(webhookEvent, cancellationToken);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to enqueue webhook event {EventType} for resource {ResourceId}; delivery skipped.",
                webhookEvent.EventType, webhookEvent.ResourceId);
        }
    }

    public async Task EnqueueEventOrThrowAsync(WebhookEvent webhookEvent, CancellationToken cancellationToken = default)
    {
        try
        {
            await EnqueueCoreAsync(webhookEvent, cancellationToken);
        }
        catch (Exception ex)
        {
            // Rows that could not be saved must not stay in the tracker: a later SaveChanges on this scope would retry them.
            foreach (var entry in dbContext.ChangeTracker.Entries<NotificationDelivery>().Where(e => e.State == EntityState.Added).ToList())
                entry.State = EntityState.Detached;
            logger.LogWarning(ex, "Failed to enqueue webhook event {EventType} for resource {ResourceId}.",
                webhookEvent.EventType, webhookEvent.ResourceId);
            throw;
        }
    }

    private async Task EnqueueCoreAsync(WebhookEvent webhookEvent, CancellationToken cancellationToken)
    {
        if (!WellKnownWebhookEvents.TryGetFamily(webhookEvent.EventType, out var family))
        {
            logger.LogWarning("Unknown webhook event type {EventType}; nothing enqueued.", webhookEvent.EventType);
            return;
        }

        var candidates = await dbContext.NotificationSubscriptions.AsNoTracking().Include(s => s.Targets)
            .Where(s => s.IsEnabled && s.Family == family)
            .ToListAsync(cancellationToken);

        var matching = candidates.Where(w => IsSubscribed(w.EventsJson, webhookEvent.EventType)).ToList();
        if (matching.Count == 0) return;

        var prepared = Prepare(webhookEvent, family);
        foreach (var subscription in matching)
            AddDeliveries(subscription, subscription.Targets.Where(t => t.IsEnabled), prepared, webhookEvent.EventType);

        await dbContext.SaveChangesAsync(cancellationToken);
    }

    /// <summary>The event body every channel delivers from, and the same values as URL placeholders.</summary>
    private sealed record PreparedEvent(string Payload, IReadOnlyDictionary<string, string?> Placeholders,
        Guid? ResourceId, string? ResourceName, DateTime Timestamp);

    private PreparedEvent Prepare(WebhookEvent webhookEvent, WebhookEventFamily family)
    {
        // KeyAccess deliberately discloses less: the certificate's id and common name stay in the
        // audit log rather than reaching an external endpoint. Suppressing here, at the single
        // choke point, means no call site can leak them by passing them in.
        var suppressIdentity = family == WebhookEventFamily.KeyAccess;
        var resourceId = suppressIdentity ? null : webhookEvent.ResourceId;
        var resourceName = suppressIdentity ? null : webhookEvent.ResourceName;

        var timestamp = _clock.GetUtcNow().UtcDateTime;

        // Only allowlisted family fields survive; anything else the caller passed is dropped.
        var data = new Dictionary<string, string?>(StringComparer.Ordinal);
        if (webhookEvent.Fields is not null)
        {
            foreach (var (key, value) in webhookEvent.Fields)
            {
                if (WebhookEventFields.For(family).Contains(key))
                    data[key] = value;
                else
                    logger.LogWarning("Dropping field {Field}: not carried by the {Family} family.", key, family);
            }
        }

        var payload = JsonSerializer.Serialize(new
        {
            @event = webhookEvent.EventType,
            family = family.ToString(),
            timestamp,
            performedBy = webhookEvent.PerformedBy,
            resourceId,
            resourceName,
            detail = webhookEvent.Detail,
            data
        }, JsonWeb);

        // The same values back the URL placeholders, so body and URL cannot disagree.
        var placeholders = new Dictionary<string, string?>(data, StringComparer.Ordinal)
        {
            ["event"] = webhookEvent.EventType,
            ["family"] = family.ToString(),
            ["timestamp"] = timestamp.ToString("O"),
            ["performedBy"] = webhookEvent.PerformedBy,
            ["resourceId"] = resourceId?.ToString(),
            ["resourceName"] = resourceName
        };

        return new PreparedEvent(payload, placeholders, resourceId, resourceName, timestamp);
    }

    private int AddDeliveries(NotificationSubscription subscription, IEnumerable<NotificationTarget> targets,
        PreparedEvent prepared, string eventType)
    {
        var added = 0;
        foreach (var target in targets)
        {
            if (!_channels.TryGetValue(target.Channel, out var channel))
            {
                logger.LogWarning("No {Channel} channel on this host; target {TargetId} skipped for {EventType}.",
                    target.Channel, target.Id.Value, LogText.SingleLine(eventType));
                continue;
            }

            var resolved = channel.Resolve(target, prepared.Placeholders);
            dbContext.NotificationDeliveries.Add(new NotificationDelivery
            {
                Id = Guid.NewGuid(),
                SubscriptionId = subscription.Id,
                TargetId = target.Id,
                Channel = target.Channel,
                EventType = eventType,
                ResourceId = prepared.ResourceId,
                ResourceName = prepared.ResourceName,
                Payload = prepared.Payload,
                ResolvedUrl = resolved.Url,
                ResolvedRecipients = resolved.Recipients?.ToList(),
                Status = "Pending",
                AttemptCount = 0,
                NextAttemptAfterUtc = prepared.Timestamp,
                CreatedAtUtc = prepared.Timestamp
            });
            added++;
        }

        return added;
    }

    /// <summary>Replaces the target set: matched by id and channel; an unknown id is a new target; a missing one is removed.</summary>
    private static void ReplaceTargets(NotificationSubscription existing, IReadOnlyList<SaveNotificationTargetRequest> wanted, DateTime now)
    {
        var kept = new List<NotificationTarget>();
        foreach (var request in wanted)
        {
            var current = request.Id is { } targetId
                ? existing.Targets.FirstOrDefault(t => t.Id.Value == targetId && t.Channel == request.Channel)
                : null;
            if (current is null)
            {
                // An id that names no target of this subscription and channel is a new target, never another's.
                var added = NewTarget(request, existing.Id, now);
                existing.Targets.Add(added);
                kept.Add(added);
                continue;
            }

            Apply(current, request, now);
            kept.Add(current);
        }

        // Removing a target from the collection deletes it; the database cascades to its deliveries.
        foreach (var removed in existing.Targets.Except(kept).ToList())
            existing.Targets.Remove(removed);
    }

    private static NotificationTarget NewTarget(SaveNotificationTargetRequest request, NotificationSubscriptionId subscriptionId,
        DateTime now)
    {
        NotificationTarget target = request switch
        {
            SaveWebhookTargetRequest webhook => new WebhookTarget
            {
                Url = webhook.Url,
                Secret = string.IsNullOrEmpty(webhook.Secret) ? null : webhook.Secret
            },
            SaveEmailTargetRequest email => new EmailTarget
            {
                Recipients = [.. email.Recipients],
                IncludeCertificateContact = email.IncludeCertificateContact
            },
            // Validation requires a URL for a new target; never store an empty one.
            SaveSlackTargetRequest slack => new SlackTarget
            {
                Url = string.IsNullOrEmpty(slack.Url)
                    ? throw new ArgumentException("A new Slack target needs its URL.", nameof(request))
                    : slack.Url
            },
            _ => throw new ArgumentOutOfRangeException(nameof(request), request.GetType().Name, "Unknown target kind.")
        };
        target.Id = new NotificationTargetId(Guid.NewGuid());
        target.SubscriptionId = subscriptionId;
        target.IsEnabled = request.IsEnabled;
        target.CreatedAtUtc = now;
        target.UpdatedAtUtc = now;
        return target;
    }

    private static void Apply(NotificationTarget target, SaveNotificationTargetRequest request, DateTime now)
    {
        target.IsEnabled = request.IsEnabled;
        target.UpdatedAtUtc = now;
        switch (target, request)
        {
            case (WebhookTarget webhook, SaveWebhookTargetRequest wanted):
                webhook.Url = wanted.Url;
                // null = keep existing secret; empty string = clear it
                if (wanted.Secret is not null)
                    webhook.Secret = wanted.Secret.Length == 0 ? null : wanted.Secret;
                break;
            case (EmailTarget email, SaveEmailTargetRequest wanted):
                email.Recipients = [.. wanted.Recipients];
                email.IncludeCertificateContact = wanted.IncludeCertificateContact;
                break;
            case (SlackTarget slack, SaveSlackTargetRequest wanted):
                // null = keep the stored URL (the Web editor and qca never see it); it cannot be cleared
                if (!string.IsNullOrEmpty(wanted.Url))
                    slack.Url = wanted.Url;
                break;
        }
    }

    /// <summary>
    /// The audit detail: family and each target as channel plus a non-personal description. Never a secret, never an
    /// email address, never a Slack URL or its ids (the audit log is immutable and cannot honour erasure).
    /// </summary>
    internal static string Describe(NotificationSubscription subscription) =>
        $"family={subscription.Family}; targets=" + string.Join(",", subscription.Targets.Select(t => t switch
        {
            WebhookTarget webhook => "webhook:" + (Uri.TryCreate(webhook.Url, UriKind.Absolute, out var uri) ? uri.Host : "?"),
            EmailTarget email => $"email:{email.Recipients.Count} recipients",
            SlackTarget => "slack",
            _ => t.Channel.ToString().ToLowerInvariant()
        }));

    private static string[] ReadSubset(string eventsJson)
    {
        try
        {
            return JsonSerializer.Deserialize<string[]>(eventsJson, JsonWeb) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    /// <summary>
    /// Whether this subscription's narrowing subset admits the event. An empty array means the whole family,
    /// which is the default for a new subscription.
    /// </summary>
    private static bool IsSubscribed(string eventsJson, string eventType)
    {
        try
        {
            var events = JsonSerializer.Deserialize<string[]>(eventsJson, JsonWeb);
            return events is null or { Length: 0 } ||
                   events.Contains(eventType, StringComparer.OrdinalIgnoreCase);
        }
        catch
        {
            // A malformed subset is treated as the whole family rather than silently delivering nothing.
            return true;
        }
    }
}
