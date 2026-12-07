using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Qertum.Services;

namespace Qertum.Tests.Migrations;

/// <summary>
/// The 1.0 webhooks become notification subscriptions with one webhook target each: ids, the encrypted secret and
/// every delivery (pending ones keep delivering) must survive the upgrade.
/// </summary>
public sealed class NotificationMigrationTests
{
    private const string BeforeNotifications = "20261105184017_AddApprovedAsCaCertificate";

    private static async Task ExecAsync(SqliteConnection connection, string sql, CancellationToken ct)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync(ct);
    }

    private static async Task<long> CountTablesAsync(SqliteConnection connection, string table, CancellationToken ct)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '{table}'";
        return (long)(await command.ExecuteScalarAsync(ct))!;
    }

    [Fact]
    public async Task MigratesWebhooksIntoSubscriptionsKeepingIdsSecretsAndPendingDeliveries()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(ct);
        var protection = new EphemeralDataProtectionProvider();
        var options = new DbContextOptionsBuilder<CertificateRequestDbContext>().UseSqlite(connection).Options;

        await using (var old = new CertificateRequestDbContext(options, protection))
            await old.GetService<IMigrator>().MigrateAsync(BeforeNotifications, ct);

        var webhookId = Guid.Parse("6f9f3c1e-1111-4222-8333-444455556666");
        var pendingId = Guid.Parse("6f9f3c1e-aaaa-4222-8333-444455556666");
        var failedId = Guid.Parse("6f9f3c1e-bbbb-4222-8333-444455556666");
        var ciphertext = protection.CreateProtector("Qertum.Services.WebhookSecret").Protect("s3cret");
        var hook = webhookId.ToString().ToUpperInvariant();
        await ExecAsync(connection, $"""
            INSERT INTO "Webhooks" ("Id","Name","Url","Family","Secret","EventsJson","IsEnabled","CreatedAtUtc","UpdatedAtUtc")
            VALUES ('{hook}','expiry','https://hooks.example.test/x','Notice','{ciphertext}','["CertificateExpiring"]',1,
                    '2026-11-01 10:00:00','2026-11-02 10:00:00');
            INSERT INTO "WebhookDeliveries" ("Id","WebhookId","EventType","ResourceId","ResourceName","Payload","ResolvedUrl",
                    "Status","AttemptCount","NextAttemptAfterUtc","LastErrorMessage","CreatedAtUtc")
            VALUES ('{pendingId.ToString().ToUpperInvariant()}','{hook}','CertificateExpiring',NULL,'www','{"{"}"a":1{"}"}',
                    'https://hooks.example.test/x?d=7','Pending',2,'2026-11-03 10:00:00','HTTP 500','2026-11-03 09:00:00'),
                   ('{failedId.ToString().ToUpperInvariant()}','{hook}','CertificateExpiring',NULL,'www','{"{"}"b":2{"}"}',
                    NULL,'Failed',5,'2026-11-03 10:00:00','HTTP 404','2026-11-02 09:00:00');
            """, ct);

        await using var db = new CertificateRequestDbContext(options, protection);
        await db.GetService<IMigrator>().MigrateAsync(cancellationToken: ct);

        var subscription = await db.NotificationSubscriptions.Include(s => s.Targets).SingleAsync(ct);
        Assert.Equal(webhookId, subscription.Id.Value);
        Assert.Equal("expiry", subscription.Name);
        Assert.Equal(WebhookEventFamily.Notice, subscription.Family);
        Assert.Equal("""["CertificateExpiring"]""", subscription.EventsJson);
        Assert.True(subscription.IsEnabled);
        Assert.Equal(new DateTime(2026, 11, 1, 10, 0, 0), subscription.CreatedAtUtc);

        var target = Assert.IsType<WebhookTarget>(Assert.Single(subscription.Targets));
        Assert.Equal("https://hooks.example.test/x", target.Url);
        Assert.Equal("s3cret", target.Secret);
        Assert.True(target.IsEnabled);
        Assert.Equal(NotificationChannelKind.Webhook, target.Channel);

        var deliveries = await db.NotificationDeliveries.OrderBy(d => d.CreatedAtUtc).ToListAsync(ct);
        Assert.Equal(2, deliveries.Count);
        Assert.All(deliveries, d =>
        {
            Assert.Equal(subscription.Id, d.SubscriptionId);
            Assert.Equal(target.Id, d.TargetId);
            Assert.Equal(NotificationChannelKind.Webhook, d.Channel);
            Assert.Equal("CertificateExpiring", d.EventType);
            Assert.Null(d.ResolvedRecipients);
        });
        Assert.Equal(failedId, deliveries[0].Id);
        Assert.Equal("Failed", deliveries[0].Status);
        Assert.Equal(5, deliveries[0].AttemptCount);
        Assert.Null(deliveries[0].ResolvedUrl);
        Assert.Equal(pendingId, deliveries[1].Id);
        Assert.Equal("Pending", deliveries[1].Status);
        Assert.Equal(2, deliveries[1].AttemptCount);
        Assert.Equal("HTTP 500", deliveries[1].LastErrorMessage);
        Assert.Equal("https://hooks.example.test/x?d=7", deliveries[1].ResolvedUrl);
        Assert.Equal("""{"a":1}""", deliveries[1].Payload);
        Assert.Equal(new DateTime(2026, 11, 3, 10, 0, 0), deliveries[1].NextAttemptAfterUtc);

        Assert.Equal(0, await CountTablesAsync(connection, "Webhooks", ct));
        Assert.Equal(0, await CountTablesAsync(connection, "WebhookDeliveries", ct));
    }
}
