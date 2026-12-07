using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Qertum.Services.Migrations;

/// <inheritdoc />
public partial class NotificationSubscriptions : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "NotificationSubscriptions",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Name = table.Column<string>(type: "TEXT", maxLength: 200, nullable: false),
                Family = table.Column<string>(type: "TEXT", maxLength: 30, nullable: false),
                EventsJson = table.Column<string>(type: "TEXT", nullable: false),
                IsEnabled = table.Column<bool>(type: "INTEGER", nullable: false),
                CreatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_NotificationSubscriptions", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "NotificationTargets",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                SubscriptionId = table.Column<Guid>(type: "TEXT", nullable: false),
                Channel = table.Column<string>(type: "TEXT", maxLength: 20, nullable: false),
                IsEnabled = table.Column<bool>(type: "INTEGER", nullable: false),
                CreatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                Recipients = table.Column<string>(type: "TEXT", nullable: true),
                IncludeCertificateContact = table.Column<bool>(type: "INTEGER", nullable: true),
                Url = table.Column<string>(type: "TEXT", maxLength: 2000, nullable: true),
                Secret = table.Column<string>(type: "TEXT", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_NotificationTargets", x => x.Id);
                table.ForeignKey(
                    name: "FK_NotificationTargets_NotificationSubscriptions_SubscriptionId",
                    column: x => x.SubscriptionId,
                    principalTable: "NotificationSubscriptions",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "NotificationDeliveries",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                SubscriptionId = table.Column<Guid>(type: "TEXT", nullable: false),
                TargetId = table.Column<Guid>(type: "TEXT", nullable: false),
                Channel = table.Column<string>(type: "TEXT", maxLength: 20, nullable: false),
                EventType = table.Column<string>(type: "TEXT", maxLength: 50, nullable: false),
                ResourceId = table.Column<Guid>(type: "TEXT", nullable: true),
                ResourceName = table.Column<string>(type: "TEXT", nullable: true),
                Payload = table.Column<string>(type: "TEXT", nullable: false),
                ResolvedUrl = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: true),
                ResolvedRecipients = table.Column<string>(type: "TEXT", nullable: true),
                Status = table.Column<string>(type: "TEXT", maxLength: 20, nullable: false),
                AttemptCount = table.Column<int>(type: "INTEGER", nullable: false),
                NextAttemptAfterUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                LastErrorMessage = table.Column<string>(type: "TEXT", nullable: true),
                CreatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_NotificationDeliveries", x => x.Id);
                table.ForeignKey(
                    name: "FK_NotificationDeliveries_NotificationTargets_TargetId",
                    column: x => x.TargetId,
                    principalTable: "NotificationTargets",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateIndex(
            name: "IX_NotificationDeliveries_Status_NextAttemptAfterUtc",
            table: "NotificationDeliveries",
            columns: new[] { "Status", "NextAttemptAfterUtc" });

        migrationBuilder.CreateIndex(
            name: "IX_NotificationDeliveries_SubscriptionId",
            table: "NotificationDeliveries",
            column: "SubscriptionId");

        migrationBuilder.CreateIndex(
            name: "IX_NotificationDeliveries_TargetId",
            table: "NotificationDeliveries",
            column: "TargetId");

        migrationBuilder.CreateIndex(
            name: "IX_NotificationSubscriptions_IsEnabled",
            table: "NotificationSubscriptions",
            column: "IsEnabled");

        migrationBuilder.CreateIndex(
            name: "IX_NotificationTargets_SubscriptionId",
            table: "NotificationTargets",
            column: "SubscriptionId");

        // Every 1.0 webhook becomes a subscription with the same id and one webhook target; deliveries keep their ids
        // and state and point at that target. The secret ciphertext moves verbatim (same Data Protection purpose).
        // A target id per webhook is drawn once into a temporary table, formatted as EF stores a Guid (upper case).
        migrationBuilder.Sql("""
            CREATE TEMP TABLE "WebhookTargetMap" AS
                SELECT "Id" AS "WebhookId", upper(hex(randomblob(16))) AS "H" FROM "Webhooks";
            """);
        migrationBuilder.Sql("""
            INSERT INTO "NotificationSubscriptions" ("Id","Name","Family","EventsJson","IsEnabled","CreatedAtUtc","UpdatedAtUtc")
                SELECT "Id","Name","Family","EventsJson","IsEnabled","CreatedAtUtc","UpdatedAtUtc" FROM "Webhooks";
            """);
        migrationBuilder.Sql("""
            INSERT INTO "NotificationTargets" ("Id","SubscriptionId","Channel","IsEnabled","CreatedAtUtc","UpdatedAtUtc","Url","Secret")
                SELECT substr(m."H",1,8)||'-'||substr(m."H",9,4)||'-4'||substr(m."H",14,3)||'-A'||substr(m."H",18,3)||'-'||substr(m."H",21,12),
                       w."Id",'Webhook',1,w."CreatedAtUtc",w."UpdatedAtUtc",w."Url",w."Secret"
                FROM "Webhooks" w JOIN "WebhookTargetMap" m ON m."WebhookId" = w."Id";
            """);
        migrationBuilder.Sql("""
            INSERT INTO "NotificationDeliveries" ("Id","SubscriptionId","TargetId","Channel","EventType","ResourceId","ResourceName",
                    "Payload","ResolvedUrl","ResolvedRecipients","Status","AttemptCount","NextAttemptAfterUtc","LastErrorMessage","CreatedAtUtc")
                SELECT d."Id",d."WebhookId",t."Id",'Webhook',d."EventType",d."ResourceId",d."ResourceName",
                       d."Payload",d."ResolvedUrl",NULL,d."Status",d."AttemptCount",d."NextAttemptAfterUtc",d."LastErrorMessage",d."CreatedAtUtc"
                FROM "WebhookDeliveries" d JOIN "NotificationTargets" t ON t."SubscriptionId" = d."WebhookId";
            """);
        migrationBuilder.Sql("""DROP TABLE "WebhookTargetMap";""");

        migrationBuilder.DropTable(
            name: "WebhookDeliveries");

        migrationBuilder.DropTable(
            name: "Webhooks");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "Webhooks",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                CreatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                EventsJson = table.Column<string>(type: "TEXT", nullable: false),
                Family = table.Column<string>(type: "TEXT", maxLength: 30, nullable: false),
                IsEnabled = table.Column<bool>(type: "INTEGER", nullable: false),
                Name = table.Column<string>(type: "TEXT", maxLength: 200, nullable: false),
                Secret = table.Column<string>(type: "TEXT", nullable: true),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                Url = table.Column<string>(type: "TEXT", maxLength: 2000, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Webhooks", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "WebhookDeliveries",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                AttemptCount = table.Column<int>(type: "INTEGER", nullable: false),
                CreatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                EventType = table.Column<string>(type: "TEXT", maxLength: 50, nullable: false),
                LastErrorMessage = table.Column<string>(type: "TEXT", nullable: true),
                NextAttemptAfterUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                Payload = table.Column<string>(type: "TEXT", nullable: false),
                ResolvedUrl = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: true),
                ResourceId = table.Column<Guid>(type: "TEXT", nullable: true),
                ResourceName = table.Column<string>(type: "TEXT", nullable: true),
                Status = table.Column<string>(type: "TEXT", maxLength: 20, nullable: false),
                WebhookId = table.Column<Guid>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_WebhookDeliveries", x => x.Id);
                table.ForeignKey(
                    name: "FK_WebhookDeliveries_Webhooks_WebhookId",
                    column: x => x.WebhookId,
                    principalTable: "Webhooks",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateIndex(
            name: "IX_WebhookDeliveries_Status_NextAttemptAfterUtc",
            table: "WebhookDeliveries",
            columns: new[] { "Status", "NextAttemptAfterUtc" });

        migrationBuilder.CreateIndex(
            name: "IX_WebhookDeliveries_WebhookId",
            table: "WebhookDeliveries",
            column: "WebhookId");

        migrationBuilder.CreateIndex(
            name: "IX_Webhooks_IsEnabled",
            table: "Webhooks",
            column: "IsEnabled");

        // Back to 1.0: only subscriptions with exactly one target, a webhook, are 1.0 webhooks. The others (email or
        // several targets) and their deliveries are dropped by a downgrade.
        migrationBuilder.Sql("""
            INSERT INTO "Webhooks" ("Id","Name","Url","Family","Secret","EventsJson","IsEnabled","CreatedAtUtc","UpdatedAtUtc")
                SELECT s."Id",s."Name",t."Url",s."Family",t."Secret",s."EventsJson",s."IsEnabled" AND t."IsEnabled",s."CreatedAtUtc",s."UpdatedAtUtc"
                FROM "NotificationSubscriptions" s JOIN "NotificationTargets" t ON t."SubscriptionId" = s."Id"
                WHERE t."Channel" = 'Webhook'
                  AND (SELECT COUNT(*) FROM "NotificationTargets" o WHERE o."SubscriptionId" = s."Id") = 1;
            """);
        migrationBuilder.Sql("""
            INSERT INTO "WebhookDeliveries" ("Id","WebhookId","EventType","ResourceId","ResourceName","Payload","ResolvedUrl",
                    "Status","AttemptCount","NextAttemptAfterUtc","LastErrorMessage","CreatedAtUtc")
                SELECT d."Id",d."SubscriptionId",d."EventType",d."ResourceId",d."ResourceName",d."Payload",d."ResolvedUrl",
                       d."Status",d."AttemptCount",d."NextAttemptAfterUtc",d."LastErrorMessage",d."CreatedAtUtc"
                FROM "NotificationDeliveries" d WHERE d."SubscriptionId" IN (SELECT "Id" FROM "Webhooks");
            """);

        migrationBuilder.DropTable(
            name: "NotificationDeliveries");

        migrationBuilder.DropTable(
            name: "NotificationTargets");

        migrationBuilder.DropTable(
            name: "NotificationSubscriptions");
    }
}
