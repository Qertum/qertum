using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Qertum.Services;
using Qertum.Services.Lifecycle;
using Qertum.Tests.BulkOperations;
using Qertum.Tests.Issuers;

namespace Qertum.Tests.UpdateCheck;

public sealed class UpdateCheckSwitchTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Api_AdminOnly_Audited_Announced_AndNoOpWritesNothing()
    {
        var audit = new RecordingAudit();
        var webhooks = new RecordingWebhooks();
        await using var host = new IssuerApiHost(services =>
        {
            services.RemoveAll<IAuditLogService>();
            services.AddSingleton<IAuditLogService>(audit);
            services.RemoveAll<INotificationPublisher>();
            services.AddSingleton<INotificationPublisher>(webhooks);
        });

        Assert.Equal(HttpStatusCode.Forbidden, (await host.Sub("sub-user", "nobody").PutAsJsonAsync("/v1/settings/update-check", new { enabled = true }, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await host.Sub("sub-alice").PutAsJsonAsync("/v1/settings/update-check", new { }, Ct)).StatusCode);
        var response = await host.Sub("sub-alice").PutAsJsonAsync("/v1/settings/update-check", new { enabled = true }, Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True((await response.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("checkForUpdates").GetBoolean());
        var entry = Assert.Single(audit.Entries, e => e.Action == WellKnownWebhookEvents.UpdateCheckChanged);
        Assert.Contains("off -> on", entry.Detail);
        var evt = Assert.Single(webhooks.Events, e => e.EventType == WellKnownWebhookEvents.UpdateCheckChanged);
        Assert.Equal("on", evt.Fields!["updateCheck"]);
        await using (var db = host.Kit.Database.CreateContext())
            Assert.True(await db.Settings.Select(s => s.CheckForUpdates).SingleAsync(Ct));

        var before = audit.Entries.Count;
        await host.Sub("sub-alice").PutAsJsonAsync("/v1/settings/update-check", new { enabled = true }, Ct);
        Assert.Equal(before, audit.Entries.Count);
    }

    [Fact]
    public async Task TurningItOn_QueuesACheckAtOnce_TurningItOffDoesNot()
    {
        await using var host = new IssuerApiHost();
        var admin = host.Sub("sub-alice");

        await admin.PutAsJsonAsync("/v1/settings/update-check", new { enabled = false }, Ct);
        await using (var db = host.Kit.Database.CreateContext())
            Assert.False(await db.BackgroundJobs.AnyAsync(j => j.JobType == WellKnownJobTypes.UpdateCheck, Ct));

        await admin.PutAsJsonAsync("/v1/settings/update-check", new { enabled = true }, Ct);
        await admin.PutAsJsonAsync("/v1/settings/update-check", new { enabled = true }, Ct);
        await using (var db = host.Kit.Database.CreateContext())
        {
            var job = Assert.Single(await db.BackgroundJobs.Where(j => j.JobType == WellKnownJobTypes.UpdateCheck).ToListAsync(Ct));
            Assert.Equal("update-check", job.ConcurrencyKey);
        }
    }

    [Fact]
    public async Task GeneralSettingsSave_NeverChangesTheSwitch()
    {
        await using var host = new IssuerApiHost();
        var admin = host.Sub("sub-alice");
        var settings = await (await admin.GetAsync("/v1/settings", Ct)).Content.ReadFromJsonAsync<JsonElement>(Ct);
        var body = JsonSerializer.Deserialize<Dictionary<string, object?>>(settings.GetRawText())!;
        body["checkForUpdates"] = true;
        Assert.Equal(HttpStatusCode.OK, (await admin.PutAsJsonAsync("/v1/settings", body, Ct)).StatusCode);
        await using (var db = host.Kit.Database.CreateContext())
            Assert.False(await db.Settings.Select(s => s.CheckForUpdates).SingleAsync(Ct));

        await admin.PutAsJsonAsync("/v1/settings/update-check", new { enabled = true }, Ct);
        body["checkForUpdates"] = false;
        Assert.Equal(HttpStatusCode.OK, (await admin.PutAsJsonAsync("/v1/settings", body, Ct)).StatusCode);
        await using (var db = host.Kit.Database.CreateContext())
            Assert.True(await db.Settings.Select(s => s.CheckForUpdates).SingleAsync(Ct));
    }

    [Fact]
    public async Task ServerVersion_CarriesTheUpdateState()
    {
        await using var host = new IssuerApiHost();
        var body = await host.Sub("sub-user", "nobody").GetFromJsonAsync<JsonElement>("/v1/server-version", Ct);
        Assert.Equal("Disabled", body.GetProperty("update").GetProperty("state").GetString());
    }
}
