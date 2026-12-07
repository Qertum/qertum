using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Services;

namespace Qertum.Tests.Notifications;

public sealed class NotificationApiTests
{
    private const string Subscriptions = "/v1/notifications/subscriptions";

    private static async Task<WebApplicationFactory<ApiServiceProgram>> FactoryAsync(CancellationToken ct, bool emailAvailable = true)
    {
        var factory = ApiServiceTests.CreateFactory(services =>
        {
            if (emailAvailable)
                services.Configure<SmtpOptions>(o => { o.Host = "smtp.example.com"; o.FromAddress = "qertum@example.com"; });
        });
        await ApiServiceTests.EnsureDbAsync(factory, ct);
        return factory;
    }

    private static HttpClient Admin(WebApplicationFactory<ApiServiceProgram> factory)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Test");
        return client;
    }

    private static HttpClient Viewer(WebApplicationFactory<ApiServiceProgram> factory)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Test-Sub", "viewer-user viewer");
        return client;
    }

    private static StringContent Json(string json) => new(json, Encoding.UTF8, "application/json");

    private const string WebhookAndEmail = """
        {"name":"pki","family":"Issuer","eventsJson":"[]","isEnabled":true,"targets":[
          {"channel":"Webhook","url":"https://hooks.example.com/x","secret":"s3cret"},
          {"channel":"Email","recipients":["pki@example.com"]}]}
        """;

    private static async Task<NotificationSubscription> CreateAsync(HttpClient admin, string body, CancellationToken ct)
    {
        var response = await admin.PostAsync(Subscriptions, Json(body), ct);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync(ApiJsonContext.Default.NotificationSubscription, ct))!;
    }

    [Fact]
    public async Task CreateWithWebhookAndEmailTargetsRoundTripsWithoutSecrets()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = await FactoryAsync(ct);
        using var admin = Admin(factory);

        var response = await admin.PostAsync(Subscriptions, Json(WebhookAndEmail), ct);
        var text = await response.Content.ReadAsStringAsync(ct);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.DoesNotContain("s3cret", text);
        Assert.Contains("\"hasSecret\":true", text);
        var created = (await response.Content.ReadFromJsonAsync(ApiJsonContext.Default.NotificationSubscription, ct))!;
        Assert.Equal($"{Subscriptions}/{created.Id}", response.Headers.Location?.ToString());
        var fetched = (await admin.GetFromJsonAsync($"{Subscriptions}/{created.Id}", ApiJsonContext.Default.NotificationSubscription, ct))!;
        Assert.Equal(2, fetched.Targets.Count);
        Assert.Equal(["pki@example.com"], fetched.Targets.OfType<EmailTarget>().Single().Recipients);
        Assert.Equal("https://hooks.example.com/x", fetched.Targets.OfType<WebhookTarget>().Single().Url);
    }

    [Fact]
    public async Task ChannelDiscriminatorMayComeLast()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = await FactoryAsync(ct);
        using var admin = Admin(factory);

        await CreateAsync(admin, """
            {"name":"pki","family":"Issuer","targets":[{"url":"https://hooks.example.com/x","channel":"Webhook"}]}
            """, ct);
    }

    [Fact]
    public async Task TargetWithoutChannelIsRejected()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = await FactoryAsync(ct);
        using var admin = Admin(factory);

        var response = await admin.PostAsync(Subscriptions,
            Json("""{"name":"pki","family":"Issuer","targets":[{"url":"https://hooks.example.com/x"}]}"""), ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("needs a \\\"channel\\\"", await response.Content.ReadAsStringAsync(ct));
    }

    [Fact]
    public async Task EmailTargetWithoutSmtpIs400WithTheMessage()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = await FactoryAsync(ct, emailAvailable: false);
        using var admin = Admin(factory);

        var response = await admin.PostAsync(Subscriptions, Json(WebhookAndEmail), ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("Email notifications are not configured on this server.", await response.Content.ReadAsStringAsync(ct));
    }

    [Fact]
    public async Task WebhookTargetOutsideTheDestinationPolicyIsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = await FactoryAsync(ct);
        using var admin = Admin(factory);

        var response = await admin.PostAsync(Subscriptions,
            Json("""{"name":"pki","family":"Issuer","targets":[{"channel":"Webhook","url":"http://169.254.169.254/latest"}]}"""), ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("Targets[0].Url", await response.Content.ReadAsStringAsync(ct));
    }

    [Fact]
    public async Task ChannelsReportEmailUnavailableWithoutHost()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = await FactoryAsync(ct, emailAvailable: false);
        using var admin = Admin(factory);

        var channels = (await admin.GetFromJsonAsync("/v1/notifications/channels",
            ApiJsonContext.Default.ListNotificationChannelStatus, ct))!;

        Assert.True(channels.Single(c => c.Kind == NotificationChannelKind.Webhook).Available);
        var email = channels.Single(c => c.Kind == NotificationChannelKind.Email);
        Assert.False(email.Available);
        Assert.Equal("Email notifications are not configured on this server.", email.Reason);
    }

    [Fact]
    public async Task UpdateAndDeleteRoundTrip()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = await FactoryAsync(ct);
        using var admin = Admin(factory);
        var created = await CreateAsync(admin, WebhookAndEmail, ct);
        var webhookId = created.Targets.OfType<WebhookTarget>().Single().Id;

        var put = await admin.PutAsync($"{Subscriptions}/{created.Id}", Json($$"""
            {"name":"renamed","family":"Issuer","targets":[{"channel":"Webhook","id":"{{webhookId}}","url":"https://hooks.example.com/y"}]}
            """), ct);
        Assert.Equal(HttpStatusCode.OK, put.StatusCode);
        var text = await put.Content.ReadAsStringAsync(ct);
        Assert.Contains("\"hasSecret\":true", text);    // null secret on update keeps the stored one
        var updated = System.Text.Json.JsonSerializer.Deserialize(text, ApiJsonContext.Default.NotificationSubscription)!;
        Assert.Equal("renamed", updated.Name);
        Assert.IsType<WebhookTarget>(Assert.Single(updated.Targets));

        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"{Subscriptions}/{created.Id}", ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"{Subscriptions}/{created.Id}", ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.PutAsync($"{Subscriptions}/{created.Id}", Json(WebhookAndEmail), ct)).StatusCode);
    }

    [Fact]
    public async Task TargetRoutesAddChangeAndRemoveOneTarget()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = await FactoryAsync(ct);
        using var admin = Admin(factory);
        var created = await CreateAsync(admin, """{"name":"pki","family":"Notice"}""", ct);
        Assert.Empty(created.Targets);
        var targets = $"{Subscriptions}/{created.Id}/targets";

        var add = await admin.PostAsync(targets, Json("""{"channel":"Webhook","url":"https://hooks.example.com/x","secret":"s3cret"}"""), ct);
        Assert.Equal(HttpStatusCode.Created, add.StatusCode);
        var webhook = Assert.IsType<WebhookTarget>((await add.Content.ReadFromJsonAsync(ApiJsonContext.Default.NotificationTarget, ct))!);
        Assert.Equal($"{targets}/{webhook.Id}", add.Headers.Location?.ToString());
        Assert.Equal(HttpStatusCode.Created,
            (await admin.PostAsync(targets, Json("""{"channel":"Email","recipients":["pki@example.com"],"includeCertificateContact":true}"""), ct)).StatusCode);

        var change = await admin.PutAsync($"{targets}/{webhook.Id}", Json("""{"channel":"Webhook","url":"https://hooks.example.com/y","isEnabled":false}"""), ct);
        Assert.Equal(HttpStatusCode.OK, change.StatusCode);
        Assert.Contains("\"hasSecret\":true", await change.Content.ReadAsStringAsync(ct));
        Assert.Equal(HttpStatusCode.BadRequest,
            (await admin.PutAsync($"{targets}/{webhook.Id}", Json("""{"channel":"Email","recipients":["a@example.com"]}"""), ct)).StatusCode);

        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"{targets}/{webhook.Id}", ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.DeleteAsync($"{targets}/{webhook.Id}", ct)).StatusCode);
        var fetched = (await admin.GetFromJsonAsync($"{Subscriptions}/{created.Id}", ApiJsonContext.Default.NotificationSubscription, ct))!;
        Assert.IsType<EmailTarget>(Assert.Single(fetched.Targets));
        Assert.Equal(HttpStatusCode.NotFound, (await admin.PostAsync($"{Subscriptions}/{Guid.NewGuid()}/targets",
            Json("""{"channel":"Webhook","url":"https://hooks.example.com/x"}"""), ct)).StatusCode);
    }

    [Fact]
    public async Task ATargetIsCheckedAgainstItsSubscriptionsFamilyAndTheDestinationPolicy()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = await FactoryAsync(ct);
        using var admin = Admin(factory);
        var created = await CreateAsync(admin, """{"name":"pki","family":"Issuer"}""", ct);
        var targets = $"{Subscriptions}/{created.Id}/targets";

        var contact = await admin.PostAsync(targets, Json("""{"channel":"Email","recipients":["a@example.com"],"includeCertificateContact":true}"""), ct);
        var metadata = await admin.PostAsync(targets, Json("""{"channel":"Webhook","url":"http://169.254.169.254/latest"}"""), ct);

        Assert.Equal(HttpStatusCode.BadRequest, contact.StatusCode);
        Assert.Contains("IncludeCertificateContact", await contact.Content.ReadAsStringAsync(ct));
        Assert.Equal(HttpStatusCode.BadRequest, metadata.StatusCode);
    }

    [Fact]
    public async Task AFieldsOnlyUpdateKeepsTargetsButRefusesAFamilyTheyDoNotFit()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = await FactoryAsync(ct);
        using var admin = Admin(factory);
        var created = await CreateAsync(admin, """
            {"name":"pki","family":"Notice","targets":[{"channel":"Email","recipients":["a@example.com"],"includeCertificateContact":true}]}
            """, ct);

        var rename = await admin.PutAsync($"{Subscriptions}/{created.Id}", Json("""{"name":"renamed","family":"Notice"}"""), ct);
        var moveFamily = await admin.PutAsync($"{Subscriptions}/{created.Id}", Json("""{"name":"renamed","family":"Issuer"}"""), ct);

        Assert.Equal(HttpStatusCode.OK, rename.StatusCode);
        var renamed = (await rename.Content.ReadFromJsonAsync(ApiJsonContext.Default.NotificationSubscription, ct))!;
        Assert.Equal("renamed", renamed.Name);
        Assert.Single(renamed.Targets);
        Assert.Equal(HttpStatusCode.BadRequest, moveFamily.StatusCode);
        Assert.Contains("Targets[0].IncludeCertificateContact", await moveFamily.Content.ReadAsStringAsync(ct));
    }

    [Fact]
    public async Task TestSendReturnsQueuedCountAndDeliveriesFilterBySubscriptionAndChannel()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = await FactoryAsync(ct);
        using var admin = Admin(factory);
        var created = await CreateAsync(admin, WebhookAndEmail, ct);
        var other = await CreateAsync(admin, """{"name":"other","family":"Issuer","targets":[{"channel":"Webhook","url":"https://hooks.example.com/z"}]}""", ct);

        var test = await admin.PostAsync($"{Subscriptions}/{created.Id}/test", Json("{}"), ct);
        Assert.Equal(HttpStatusCode.Accepted, test.StatusCode);
        Assert.Equal(2, (await test.Content.ReadFromJsonAsync(ApiJsonContext.Default.SendNotificationTestResponse, ct))!.Queued);
        await admin.PostAsync($"{Subscriptions}/{other.Id}/test", Json("{}"), ct);

        var mine = (await admin.GetFromJsonAsync($"/v1/notifications/deliveries?subscriptionId={created.Id}",
            ApiJsonContext.Default.ListNotificationDeliveryResponse, ct))!;
        Assert.Equal(2, mine.Count);
        var email = (await admin.GetFromJsonAsync($"/v1/notifications/deliveries?channel=Email",
            ApiJsonContext.Default.ListNotificationDeliveryResponse, ct))!;
        Assert.Equal(NotificationChannelKind.Email, Assert.Single(email).Channel);
        Assert.Equal(3, (await admin.GetFromJsonAsync("/v1/notifications/deliveries",
            ApiJsonContext.Default.ListNotificationDeliveryResponse, ct))!.Count);
        Assert.Equal(HttpStatusCode.NotFound,
            (await admin.PostAsync($"{Subscriptions}/{Guid.NewGuid()}/test", Json("{}"), ct)).StatusCode);
    }

    [Fact]
    public async Task ViewerIsForbidden()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = await FactoryAsync(ct);
        using var viewer = Viewer(factory);
        var id = Guid.NewGuid();

        foreach (var response in new[]
                 {
                     await viewer.GetAsync(Subscriptions, ct),
                     await viewer.GetAsync($"{Subscriptions}/{id}", ct),
                     await viewer.PostAsync(Subscriptions, Json(WebhookAndEmail), ct),
                     await viewer.PutAsync($"{Subscriptions}/{id}", Json(WebhookAndEmail), ct),
                     await viewer.DeleteAsync($"{Subscriptions}/{id}", ct),
                     await viewer.PostAsync($"{Subscriptions}/{id}/test", Json("{}"), ct),
                     await viewer.GetAsync("/v1/notifications/deliveries", ct),
                     await viewer.GetAsync("/v1/notifications/channels", ct)
                 })
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task LegacyUpdateOfMultiTargetSubscriptionIsRefusedWith409()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = await FactoryAsync(ct);
        using var admin = Admin(factory);
        var created = await CreateAsync(admin, WebhookAndEmail, ct);
        var legacy = new { name = "x", url = "https://hooks.example.com/x", family = "Issuer", eventsJson = "[]", isEnabled = true };

        var put = await admin.PutAsJsonAsync($"/v1/webhooks/{created.Id}", legacy, ct);
        var delete = await admin.DeleteAsync($"/v1/webhooks/{created.Id}", ct);

        Assert.Equal(HttpStatusCode.Conflict, put.StatusCode);
        Assert.Contains("/v1/notifications/subscriptions", await put.Content.ReadAsStringAsync(ct));
        Assert.Equal(HttpStatusCode.Conflict, delete.StatusCode);
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
        Assert.Equal(2, await db.NotificationTargets.CountAsync(t => t.SubscriptionId == created.Id, ct));
    }

    [Fact]
    public async Task LegacyListHidesMultiTargetSubscriptions()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = await FactoryAsync(ct);
        using var admin = Admin(factory);
        var multi = await CreateAsync(admin, WebhookAndEmail, ct);
        var single = await CreateAsync(admin, """{"name":"one","family":"Issuer","targets":[{"channel":"Webhook","url":"https://hooks.example.com/1"}]}""", ct);

        var list = (await admin.GetFromJsonAsync("/v1/webhooks", ApiJsonContext.Default.ListWebhook, ct))!;

        Assert.Equal(single.Id.Value, Assert.Single(list).Id.Value);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"/v1/webhooks/{multi.Id}", ct)).StatusCode);
    }

    [Fact]
    public async Task LegacyResponsesCarryDeprecationHeader()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = await FactoryAsync(ct);
        using var admin = Admin(factory);

        var response = await admin.GetAsync("/v1/webhooks", ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("@1796083200", Assert.Single(response.Headers.GetValues("Deprecation")));
        Assert.Contains("</v1/notifications/subscriptions>; rel=\"successor-version\"", response.Headers.GetValues("Link"));
    }
}
