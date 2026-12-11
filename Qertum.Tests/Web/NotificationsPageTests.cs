using System.Net;
using System.Text;
using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.JSInterop;
using Qertum.Services;
using Qertum.Web.Components.Pages;
using NotificationsPage = Qertum.Web.Components.Pages.Notifications;

namespace Qertum.Tests.Web;

/// <summary>The Notifications page: subscriptions with webhook and email targets, a tab per channel.</summary>
public sealed class NotificationsPageTests : IDisposable
{
    private readonly List<BunitContext> _contexts = [];

    private const string Subscriptions = """
        [{"id":"6f9f3c1e-1111-4222-8333-444455556666","name":"expiry","family":"Notice","eventsJson":"[]","isEnabled":true,
          "targets":[{"channel":"Webhook","id":"6f9f3c1e-2222-4222-8333-444455556666","url":"https://hooks.example.com/x","hasSecret":true,"isEnabled":true},
                     {"channel":"Email","id":"6f9f3c1e-3333-4222-8333-444455556666","recipients":["pki@example.com"],"includeCertificateContact":true,"isEnabled":true},
                     {"channel":"Slack","id":"6f9f3c1e-6666-4222-8333-444455556666","hasUrl":true,"maskedUrl":"hooks.slack.com/services/T0ABC/B0DEF/••••","isEnabled":true}]}]
        """;

    private sealed class Stub(bool emailAvailable, List<(HttpMethod Method, string Path, string? Body)> log) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            lock (log) log.Add((request.Method, request.RequestUri!.PathAndQuery, body));
            var json = request.RequestUri!.AbsolutePath switch
            {
                "/v1/notifications/subscriptions" when request.Method == HttpMethod.Post =>
                    """{"id":"6f9f3c1e-4444-4222-8333-444455556666","name":"new","family":"Issuer","eventsJson":"[]","isEnabled":true,"targets":[]}""",
                "/v1/notifications/subscriptions" => Subscriptions,
                "/v1/notifications/channels" => emailAvailable
                    ? """[{"kind":"Webhook","available":true},{"kind":"Email","available":true,"plainText":true},{"kind":"Slack","available":true}]"""
                    : """[{"kind":"Webhook","available":true},{"kind":"Email","available":false,"reason":"Email notifications are not configured on this server."}]""",
                "/v1/notifications/deliveries" => """[{"id":"6f9f3c1e-5555-4222-8333-444455556666","subscriptionId":"6f9f3c1e-1111-4222-8333-444455556666","targetId":"6f9f3c1e-3333-4222-8333-444455556666","channel":"Email","eventType":"CertificateExpiring","resourceName":"www.example.com","status":"Failed","attemptCount":5,"nextAttemptAfterUtc":"2026-11-25T10:00:00Z","lastErrorMessage":"SMTP 550: no","createdAtUtc":"2026-11-25T09:00:00Z"}]""",
                "/v1/webhook-destinations" => """{"publicMode":"AnyPublic","initialized":true,"rules":[]}""",
                _ => "[]"
            };
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
        }
    }

    private (BunitContext Context, List<(HttpMethod Method, string Path, string? Body)> Log) NewContext(bool admin = false, bool emailAvailable = true)
    {
        var context = new BunitContext();
        _contexts.Add(context);
        var auth = context.AddAuthorization().SetAuthorized("alice").SetPolicies(AppPermissions.SettingsEdit);
        if (admin) auth.SetRoles("admin");
        context.JSInterop.Mode = JSRuntimeMode.Loose;
        context.Services.AddSingleton(TimeProvider.System);
        context.Services.AddAutomationSnippets();
        var log = new List<(HttpMethod Method, string Path, string? Body)>();
        context.Services.AddSingleton(_ => new CertificateRequestsApiClient(
            new HttpClient(new Stub(emailAvailable, log)) { BaseAddress = new Uri("http://api.test/") }));
        return (context, log);
    }

    public void Dispose()
    {
        foreach (var context in _contexts) context.Dispose();
    }

    [Fact]
    public void ListsSubscriptionsWithChannelBadgesOnThreeTabs()
    {
        var (context, _) = NewContext();
        var cut = context.Render<NotificationsPage>();

        cut.WaitForAssertion(() => Assert.Contains("expiry", cut.Markup));
        Assert.NotNull(cut.Find("#notifications-tab-subscriptions"));
        Assert.NotNull(cut.Find("#notifications-tab-webhook"));
        Assert.NotNull(cut.Find("#notifications-tab-email"));
        Assert.Equal(["webhook", "email", "slack"], cut.FindAll("[data-test='channel-badge']").Select(b => b.TextContent.Trim()));
        Assert.DoesNotContain("pki@example.com", cut.Find("table").TextContent);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TheDestinationPolicyIsOnTheWebhookTabForAdminsOnly(bool admin)
    {
        var (context, _) = NewContext(admin);
        var cut = context.Render<NotificationsPage>();
        cut.WaitForAssertion(() => Assert.Contains("expiry", cut.Markup));

        cut.Find("#notifications-tab-webhook").Click();

        if (admin)
            cut.WaitForAssertion(() => Assert.NotNull(cut.Find("#destination-public-mode")));
        else
            Assert.Empty(cut.FindAll("#destination-public-mode"));
    }

    [Fact]
    public void TheEmailTabShowsHistoryAndThePlainSmtpWarning()
    {
        var (context, _) = NewContext();
        var cut = context.Render<NotificationsPage>();
        cut.WaitForAssertion(() => Assert.Contains("expiry", cut.Markup));

        cut.Find("#notifications-tab-email").Click();

        cut.WaitForAssertion(() => Assert.Contains("SMTP 550: no", cut.Markup));
        Assert.NotNull(cut.Find("[data-test='smtp-plaintext-warning']"));
    }

    [Fact]
    public void TheEmailTabNamesTheVariablesWhenEmailIsUnavailable()
    {
        var (context, _) = NewContext(emailAvailable: false);
        var cut = context.Render<NotificationsPage>();
        cut.WaitForAssertion(() => Assert.Contains("expiry", cut.Markup));

        cut.Find("#notifications-tab-email").Click();

        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("[data-test='email-unavailable']")));
        Assert.Contains("Notifications__Email__Smtp__Host", cut.Find("[data-test='email-unavailable']").TextContent);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AddEmailIsOfferedOnlyWhenEmailIsAvailable(bool available)
    {
        var (context, _) = NewContext(emailAvailable: available);
        var cut = context.Render<NotificationsPage>();
        cut.WaitForAssertion(() => Assert.Contains("expiry", cut.Markup));

        cut.Find("[data-test='new-subscription']").Click();

        Assert.NotNull(cut.Find("[data-test='add-webhook']"));
        Assert.Equal(available ? 1 : 0, cut.FindAll("[data-test='add-email']").Count);
    }

    [Fact]
    public void TheContactOptionIsOfferedOnlyForTheNoticeFamily()
    {
        var (context, _) = NewContext();
        var cut = context.Render<NotificationsPage>();
        cut.WaitForAssertion(() => Assert.Contains("expiry", cut.Markup));
        cut.Find("[data-test='new-subscription']").Click();
        cut.Find("[data-test='add-email']").Click();

        Assert.Empty(cut.FindAll("[data-test='include-contact']"));
        cut.Find("[data-test='family']").Change(nameof(WebhookEventFamily.Notice));
        Assert.NotNull(cut.Find("[data-test='include-contact']"));
    }

    [Fact]
    public void SavingPostsTheSubscriptionWithItsTargets()
    {
        var (context, log) = NewContext();
        var cut = context.Render<NotificationsPage>();
        cut.WaitForAssertion(() => Assert.Contains("expiry", cut.Markup));
        cut.Find("[data-test='new-subscription']").Click();
        cut.Find("[data-test='name']").Change("new");
        cut.Find("[data-test='family']").Change(nameof(WebhookEventFamily.Issuer));
        cut.Find("[data-test='add-webhook']").Click();
        cut.Find("[data-test='webhook-url']").Change("https://hooks.example.com/new");
        cut.Find("[data-test='add-email']").Click();
        cut.Find("[data-test='email-recipients']").Change("a@example.com\nb@example.com\n");

        cut.Find("[data-test='notification-apply']").Click();

        cut.WaitForAssertion(() => Assert.Contains(log, r => r.Method == HttpMethod.Post && r.Path == "/v1/notifications/subscriptions"));
        var body = log.Single(r => r.Method == HttpMethod.Post).Body!;
        Assert.Contains("\"channel\":\"Webhook\"", body);
        Assert.Contains("\"url\":\"https://hooks.example.com/new\"", body);
        Assert.Contains("\"channel\":\"Email\"", body);
        Assert.Contains("\"recipients\":[\"a@example.com\",\"b@example.com\"]", body);
    }

    [Fact]
    public void TheSlackTabShowsSlackDeliveries()
    {
        var (context, log) = NewContext();
        var cut = context.Render<NotificationsPage>();
        cut.WaitForAssertion(() => Assert.Contains("expiry", cut.Markup));

        cut.Find("#notifications-tab-slack").Click();

        cut.WaitForAssertion(() => Assert.Contains(log, r => r.Path.StartsWith("/v1/notifications/deliveries", StringComparison.Ordinal)
            && r.Path.Contains("channel=Slack", StringComparison.Ordinal)));
        cut.WaitForAssertion(() => Assert.Contains("Recent Slack deliveries", cut.Markup, StringComparison.Ordinal));
        Assert.DoesNotContain("webhook deliveries", cut.Markup, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(NotificationChannelKind.Webhook, "Webhook delivery: Delivered")]
    [InlineData(NotificationChannelKind.Email, "Email delivery: Delivered")]
    [InlineData(NotificationChannelKind.Slack, "Slack delivery: Delivered")]
    public void TheTimelineNamesEachDeliveryByItsChannel(NotificationChannelKind channel, string expected) =>
        Assert.Equal(expected, Qertum.Web.Components.Shared.CertificateTimeline.Describe(
            new TimelineEntry { Kind = TimelineEntryKind.WebhookDelivery, Channel = channel, Action = "Delivered" }));

    [Fact]
    public void AddSlackOffersAPasswordFieldForTheUrl()
    {
        var (context, _) = NewContext();
        var cut = context.Render<NotificationsPage>();
        cut.WaitForAssertion(() => Assert.Contains("expiry", cut.Markup));
        cut.Find("[data-test='new-subscription']").Click();

        cut.Find("[data-test='add-slack']").Click();

        var input = cut.Find("[data-test='slack-url']");
        Assert.Equal("password", input.GetAttribute("type"));
        Assert.Equal("off", input.GetAttribute("autocomplete"));
        Assert.NotNull(cut.Find("[data-test='target-slack']"));
    }

    [Fact]
    public void AnExistingSlackTargetShowsOnlyTheMaskAndKeepsTheUrlWhenLeftEmpty()
    {
        var (context, log) = NewContext();
        var cut = context.Render<NotificationsPage>();
        cut.WaitForAssertion(() => Assert.Contains("expiry", cut.Markup));
        cut.FindAll("button").First(b => b.TextContent.Contains("Edit", StringComparison.Ordinal)).Click();

        Assert.Contains("leave blank to keep", cut.Find("[aria-label='Signing secret']").GetAttribute("placeholder"), StringComparison.Ordinal);
        var target = cut.Find("[data-test='target-slack']");
        Assert.Contains("hooks.slack.com/services/T0ABC/B0DEF/••••", target.TextContent);
        var input = cut.Find("[data-test='slack-url']");
        Assert.True(string.IsNullOrEmpty(input.GetAttribute("value")));
        Assert.Contains("keep", input.GetAttribute("placeholder"), StringComparison.OrdinalIgnoreCase);

        cut.Find("[data-test='notification-apply']").Click();

        cut.WaitForAssertion(() => Assert.Contains(log, r => r.Method == HttpMethod.Put));
        var body = log.Single(r => r.Method == HttpMethod.Put).Body!;
        Assert.Contains("\"channel\":\"Slack\"", body);
        Assert.Contains("\"id\":\"6f9f3c1e-6666-4222-8333-444455556666\"", body);
        Assert.DoesNotContain("\"url\":\"", body.Split("\"channel\":\"Slack\"")[1]);
    }

    [Fact]
    public void ANewSlackUrlIsSent()
    {
        var (context, log) = NewContext();
        var cut = context.Render<NotificationsPage>();
        cut.WaitForAssertion(() => Assert.Contains("expiry", cut.Markup));
        cut.Find("[data-test='new-subscription']").Click();
        cut.Find("[data-test='name']").Change("slack");
        cut.Find("[data-test='add-slack']").Click();
        cut.Find("[data-test='slack-url']").Change("https://hooks.slack.com/services/T0ABC/B0DEF/secret123");

        cut.Find("[data-test='notification-apply']").Click();

        cut.WaitForAssertion(() => Assert.Contains(log, r => r.Method == HttpMethod.Post && r.Path == "/v1/notifications/subscriptions"));
        Assert.Contains("\"url\":\"https://hooks.slack.com/services/T0ABC/B0DEF/secret123\"",
            log.Single(r => r.Method == HttpMethod.Post).Body!);
        Assert.DoesNotContain("secret123", cut.Markup);
    }

    [Fact]
    public void TheOldWebhooksAddressRedirects()
    {
        var (context, _) = NewContext();
        var nav = context.Services.GetRequiredService<NavigationManager>();

        context.Render<Qertum.Web.Components.Pages.Webhooks>();

        Assert.EndsWith("/notifications?tab=webhook", nav.Uri);
    }
}
