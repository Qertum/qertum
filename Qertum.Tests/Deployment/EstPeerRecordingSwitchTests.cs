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

namespace Qertum.Tests.Deployment;

public sealed class EstPeerRecordingSwitchTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Route = "/v1/settings/est-peer-recording";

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

        Assert.Equal(HttpStatusCode.Forbidden, (await host.Sub("sub-user", "nobody").PutAsJsonAsync(Route, new { enabled = false }, Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await host.Sub("sub-alice").PutAsJsonAsync(Route, new { }, Ct)).StatusCode);
        var response = await host.Sub("sub-alice").PutAsJsonAsync(Route, new { enabled = false }, Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False((await response.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("recordEstPeerAddresses").GetBoolean());
        var entry = Assert.Single(audit.Entries, e => e.Action == WellKnownWebhookEvents.EstPeerRecordingChanged);
        Assert.Equal("EST peer recording: on -> off", entry.Detail);
        var evt = Assert.Single(webhooks.Events, e => e.EventType == WellKnownWebhookEvents.EstPeerRecordingChanged);
        Assert.Equal("off", evt.Fields!["estPeerRecording"]);
        await using (var db = host.Kit.Database.CreateContext())
            Assert.False(await db.Settings.Select(s => s.RecordEstPeerAddresses).SingleAsync(Ct));

        var before = audit.Entries.Count;
        await host.Sub("sub-alice").PutAsJsonAsync(Route, new { enabled = false }, Ct);
        Assert.Equal(before, audit.Entries.Count);
    }

    [Fact]
    public async Task GeneralSettingsSave_NeverChangesTheSwitch()
    {
        await using var host = new IssuerApiHost();
        var admin = host.Sub("sub-alice");
        var settings = await (await admin.GetAsync("/v1/settings", Ct)).Content.ReadFromJsonAsync<JsonElement>(Ct);
        var body = JsonSerializer.Deserialize<Dictionary<string, object?>>(settings.GetRawText())!;
        body["recordEstPeerAddresses"] = false;
        Assert.Equal(HttpStatusCode.OK, (await admin.PutAsJsonAsync("/v1/settings", body, Ct)).StatusCode);
        await using (var db = host.Kit.Database.CreateContext())
            Assert.True(await db.Settings.Select(s => s.RecordEstPeerAddresses).SingleAsync(Ct));

        await admin.PutAsJsonAsync(Route, new { enabled = false }, Ct);
        body["recordEstPeerAddresses"] = true;
        Assert.Equal(HttpStatusCode.OK, (await admin.PutAsJsonAsync("/v1/settings", body, Ct)).StatusCode);
        await using (var db = host.Kit.Database.CreateContext())
            Assert.False(await db.Settings.Select(s => s.RecordEstPeerAddresses).SingleAsync(Ct));
    }
}
