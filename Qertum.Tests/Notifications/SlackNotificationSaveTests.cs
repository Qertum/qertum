using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Qertum.Services;
using Qertum.Services.Validators;
using Qertum.Tests.Policies;

namespace Qertum.Tests.Notifications;

/// <summary>
/// Saving Slack targets: the URL is required when a target is new, kept when an update leaves it out, never
/// cleared, never written into audit detail or delivery rows, and checked against the destination policy.
/// </summary>
public sealed class SlackNotificationSaveTests
{
    private const string Url = "https://hooks.slack.com/services/T0ABC/B0DEF/xyz123token";
    private const string Rotated = "https://hooks.slack.com/services/T0ABC/B0DEF/rotated456";

    private static INotificationChannel[] Channels() =>
        [new WebhookNotificationChannel(), new NotificationSubscriptionServiceTests.FakeEmailChannel(true), new SlackNotificationChannel()];

    private static SaveNotificationSubscriptionRequest Request(params SaveNotificationTargetRequest[] targets) =>
        new() { Name = "pki", Family = WebhookEventFamily.Issuer, Targets = [.. targets] };

    private static NotificationService Service(PolicyTestDb harness) =>
        new(harness.Db, harness.Audit, NullLogger<NotificationService>.Instance, Channels());

    private static async Task<SlackTarget> ReloadSlackAsync(PolicyTestDb harness, CancellationToken ct)
    {
        harness.Db.ChangeTracker.Clear();
        return await harness.Db.NotificationTargets.OfType<SlackTarget>().SingleAsync(ct);
    }

    private static IEnumerable<string> Errors(SaveNotificationTargetRequest target) =>
        new SaveNotificationSubscriptionRequestValidator(Channels()).Validate(Request(target)).Errors
            .Select(e => $"{e.PropertyName}: {e.ErrorMessage}");

    [Fact]
    public void Validator_AcceptsAnIncomingWebhook() => Assert.Empty(Errors(new SaveSlackTargetRequest { Url = Url }));

    [Fact]
    public void Validator_ANewTargetNeedsAUrl() =>
        Assert.Contains(Errors(new SaveSlackTargetRequest { Url = null }), e => e.StartsWith("Targets[0].Url", StringComparison.Ordinal));

    [Fact]
    public void Validator_AnExistingTargetMayLeaveTheUrlOut() =>
        Assert.Empty(Errors(new SaveSlackTargetRequest { Id = Guid.NewGuid(), Url = null }));

    [Fact]
    public void Validator_TheUrlCannotBeCleared() =>
        Assert.Contains(Errors(new SaveSlackTargetRequest { Id = Guid.NewGuid(), Url = "" }), e => e.StartsWith("Targets[0].Url", StringComparison.Ordinal));

    [Fact]
    public void Validator_WorkflowBuilderUrlsAreExplained() =>
        Assert.Contains(Errors(new SaveSlackTargetRequest { Url = "https://hooks.slack.com/triggers/T0ABC/123/abc" }),
            e => e.Contains("Workflow Builder", StringComparison.Ordinal));

    [Theory]
    [InlineData("https://hooks.slack.com/services/T0ABC/B0DEF/{commonName}")]
    [InlineData("https://example.com/services/T0ABC/B0DEF/x")]
    public void Validator_RefusesOtherUrls(string url) =>
        Assert.Contains(Errors(new SaveSlackTargetRequest { Url = url }), e => e.StartsWith("Targets[0].Url", StringComparison.Ordinal));

    [Fact]
    public async Task Service_NullKeepsAndAValueReplaces_OnBothUpdatePaths()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var service = Service(harness);
        var created = await service.CreateAsync(Request(new SaveSlackTargetRequest { Url = Url }), "alice", ct);
        var targetId = created.Targets[0].Id;

        // The Web editor sends the whole list back with the URL left out.
        await service.UpdateAsync(created.Id, Request(new SaveSlackTargetRequest { Id = targetId.Value, Url = null }), "alice", ct);
        Assert.Equal(Url, (await ReloadSlackAsync(harness, ct)).Url);

        await service.UpdateTargetAsync(created.Id, targetId, new SaveSlackTargetRequest { Url = null, IsEnabled = false }, "alice", ct);
        var disabled = await ReloadSlackAsync(harness, ct);
        Assert.Equal(Url, disabled.Url);
        Assert.False(disabled.IsEnabled);

        await service.UpdateTargetAsync(created.Id, targetId, new SaveSlackTargetRequest { Url = Rotated }, "alice", ct);
        Assert.Equal(Rotated, (await ReloadSlackAsync(harness, ct)).Url);
    }

    [Fact]
    public async Task Service_AuditNamesTheChannelOnly()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);

        await Service(harness).CreateAsync(Request(new SaveSlackTargetRequest { Url = Url }), "alice", ct);

        var detail = Assert.Single(harness.Audit.Entries).Detail;
        Assert.Contains("targets=slack", detail, StringComparison.Ordinal);
        Assert.DoesNotContain("hooks.slack.com", detail, StringComparison.Ordinal);
        Assert.DoesNotContain("T0ABC", detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Service_DeliveryRowsCarryNoUrl()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        var service = Service(harness);
        var created = await service.CreateAsync(Request(new SaveSlackTargetRequest { Url = Url }), "alice", ct);

        Assert.Equal(1, await service.SendTestAsync(created.Id, null, "alice", ct));

        var row = await harness.Db.NotificationDeliveries.SingleAsync(ct);
        Assert.Equal(NotificationChannelKind.Slack, row.Channel);
        Assert.Null(row.ResolvedUrl);
        Assert.DoesNotContain("xyz123token", row.Payload, StringComparison.Ordinal);
    }

    private static HttpClient Admin(WebApplicationFactory<ApiServiceProgram> factory)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Test");
        return client;
    }

    private static StringContent Json(string json) => new(json, Encoding.UTF8, "application/json");

    [Fact]
    public async Task Api_RoundTripsWithTheMaskOnly()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = ApiServiceTests.CreateFactory(_ => { });
        await ApiServiceTests.EnsureDbAsync(factory, ct);
        using var admin = Admin(factory);

        var created = await admin.PostAsync("/v1/notifications/subscriptions",
            Json($$"""{"name":"pki","family":"Issuer","targets":[{"channel":"Slack","url":"{{Url}}"}]}"""), ct);
        var body = await created.Content.ReadAsStringAsync(ct);

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.Contains("\"hasUrl\":true", body, StringComparison.Ordinal);
        Assert.Contains("hooks.slack.com/services/T0ABC/B0DEF/", body, StringComparison.Ordinal);
        Assert.DoesNotContain("xyz123token", body, StringComparison.Ordinal);

        var list = await admin.GetStringAsync("/v1/notifications/subscriptions", ct);
        Assert.DoesNotContain("xyz123token", list, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Api_AddingATargetWithoutAUrlIsRefusedEvenWithAnId()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = ApiServiceTests.CreateFactory(_ => { });
        await ApiServiceTests.EnsureDbAsync(factory, ct);
        using var admin = Admin(factory);
        var created = await admin.PostAsync("/v1/notifications/subscriptions", Json("""{"name":"pki","family":"Issuer"}"""), ct);
        var id = System.Text.Json.JsonDocument.Parse(await created.Content.ReadAsStringAsync(ct)).RootElement.GetProperty("id").GetString();

        var added = await admin.PostAsync($"/v1/notifications/subscriptions/{id}/targets",
            Json($$"""{"channel":"Slack","id":"{{Guid.NewGuid()}}"}"""), ct);
        var replaced = await admin.PutAsync($"/v1/notifications/subscriptions/{id}",
            Json($$"""{"name":"pki","family":"Issuer","targets":[{"channel":"Slack","id":"{{Guid.NewGuid()}}"}]}"""), ct);

        Assert.Equal(HttpStatusCode.BadRequest, added.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, replaced.StatusCode);
        Assert.Contains("Targets[0].Url", await replaced.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Api_ATargetPutWithoutIdOrUrlSwitchesItAndKeepsTheUrl()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = ApiServiceTests.CreateFactory(_ => { });
        await ApiServiceTests.EnsureDbAsync(factory, ct);
        using var admin = Admin(factory);
        var created = await admin.PostAsync("/v1/notifications/subscriptions",
            Json($$"""{"name":"pki","family":"Issuer","targets":[{"channel":"Slack","url":"{{Url}}"}]}"""), ct);
        var root = System.Text.Json.JsonDocument.Parse(await created.Content.ReadAsStringAsync(ct)).RootElement;
        var id = root.GetProperty("id").GetString();
        var targetId = root.GetProperty("targets")[0].GetProperty("id").GetString();

        var updated = await admin.PutAsync($"/v1/notifications/subscriptions/{id}/targets/{targetId}",
            Json("""{"channel":"Slack","isEnabled":false}"""), ct);
        var body = await updated.Content.ReadAsStringAsync(ct);

        Assert.Equal(HttpStatusCode.OK, updated.StatusCode);
        Assert.Contains("\"isEnabled\":false", body, StringComparison.Ordinal);
        Assert.Contains("\"hasUrl\":true", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Api_ListedPublicWithoutTheSlackRuleNamesTheOriginToAllow()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = ApiServiceTests.CreateFactory(_ => { });
        await ApiServiceTests.EnsureDbAsync(factory, ct);
        using var admin = Admin(factory);
        Assert.True((await admin.PutAsync("/v1/webhook-destinations/mode", Json("""{"publicMode":"ListedPublic"}"""), ct)).IsSuccessStatusCode);

        var refused = await admin.PostAsync("/v1/notifications/subscriptions",
            Json($$"""{"name":"pki","family":"Issuer","targets":[{"channel":"Slack","url":"{{Url}}"}]}"""), ct);
        var body = await refused.Content.ReadAsStringAsync(ct);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains("Targets[0].Url", body, StringComparison.Ordinal);
        Assert.Contains("https://hooks.slack.com", body, StringComparison.Ordinal);
        Assert.DoesNotContain("xyz123token", body, StringComparison.Ordinal);
    }
}
