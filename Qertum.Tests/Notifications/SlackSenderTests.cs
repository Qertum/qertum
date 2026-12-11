using System.Net;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Qertum.QueueConsumer;
using Qertum.Services;
using Qertum.Services.Webhooks;

namespace Qertum.Tests.Notifications;

/// <summary>
/// What Slack answers decides the result: 200 delivered, 429 and 5xx retried (429 after <c>Retry-After</c>),
/// 400/403/404/410 failed at once with Slack's code. The URL never reaches a log line or a stored reason.
/// </summary>
public sealed class SlackSenderTests : IAsyncDisposable
{
    private const string Url = "https://hooks.slack.com/services/T0ABC/B0DEF/xyz123token";
    private const string Payload = """{"event":"Issued","family":"CertificateRequest","timestamp":"2026-12-08T10:30:00Z","performedBy":"alice","resourceName":"web01","data":{}}""";

    private readonly SqliteConnection _anchor;
    private readonly ServiceProvider _provider;

    public SlackSenderTests()
    {
        var connectionString = $"Data Source=file:slacksender_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
        _anchor = new SqliteConnection(connectionString);
        _anchor.Open();
        var services = new ServiceCollection();
        services.AddSingleton<IDataProtectionProvider>(new EphemeralDataProtectionProvider());
        services.AddScoped(sp => new CertificateRequestDbContext(
            new DbContextOptionsBuilder<CertificateRequestDbContext>().UseSqlite(connectionString).Options,
            sp.GetRequiredService<IDataProtectionProvider>()));
        services.AddScoped<IWebhookDestinationPolicyService, WebhookDestinationPolicyService>();
        _provider = services.BuildServiceProvider();
        using var scope = _provider.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
        db.Database.EnsureCreated();
        db.WebhookDestinationPolicyStates.Add(new WebhookDestinationPolicyState { Id = 1, Initialized = true, JsonPublicMode = WebhookPublicMode.AnyPublic });
        db.SaveChanges();
    }

    public async ValueTask DisposeAsync()
    {
        await _provider.DisposeAsync();
        await _anchor.DisposeAsync();
    }

    private sealed class Stub(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<(Uri? Uri, string Body, bool HasPolicy)> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add((request.RequestUri, await request.Content!.ReadAsStringAsync(cancellationToken),
                request.Options.TryGetValue(WebhookDestinationHttpHandler.PolicyKey, out _)));
            return respond(request);
        }

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) =>
            SendAsync(request, cancellationToken).GetAwaiter().GetResult();
    }

    private sealed class CapturingLogger : ILogger<SlackSender>
    {
        public List<string> Lines { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) => Lines.Add(formatter(state, exception) + exception);
    }

    private static HttpResponseMessage Answer(HttpStatusCode status, string body = "ok", (string, string)? header = null)
    {
        var response = new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "text/plain") };
        if (header is { } h) response.Headers.TryAddWithoutValidation(h.Item1, h.Item2);
        return response;
    }

    private (SlackSender Sender, Stub Stub, CapturingLogger Log, HttpClient Client) Create(Func<HttpRequestMessage, HttpResponseMessage> respond,
        TimeProvider? clock = null)
    {
        var stub = new Stub(respond);
        var log = new CapturingLogger();
        var client = new HttpClient(stub);
        var sender = new SlackSender(client, _provider.GetRequiredService<IServiceScopeFactory>(),
            Microsoft.Extensions.Options.Options.Create(new NotificationsOptions()), log, clock);
        return (sender, stub, log, client);
    }

    private static NotificationDelivery Delivery() => new()
    {
        Id = Guid.NewGuid(), Channel = NotificationChannelKind.Slack, EventType = "Issued", Payload = Payload,
        Status = "Pending", NextAttemptAfterUtc = DateTime.UtcNow, CreatedAtUtc = DateTime.UtcNow
    };

    private async Task<NotificationSendResult> SendAsync(HttpStatusCode status, string body = "ok", (string, string)? header = null,
        string? url = Url)
    {
        var (sender, _, log, client) = Create(_ => Answer(status, body, header));
        using (client)
        {
            var result = await sender.SendAsync(Delivery(), new SlackTarget { Url = url }, TestContext.Current.CancellationToken);
            Assert.All(log.Lines, line => Assert.DoesNotContain("xyz123token", line, StringComparison.Ordinal));
            Assert.All(log.Lines, line => Assert.DoesNotContain("T0ABC", line, StringComparison.Ordinal));
            return result;
        }
    }

    [Fact]
    public async Task Ok_IsDeliveredAsBlockKitThroughThePolicyCheckedClient()
    {
        var (sender, stub, _, client) = Create(_ => Answer(HttpStatusCode.OK));
        using (client)
        {
            var result = await sender.SendAsync(Delivery(), new SlackTarget { Url = Url }, TestContext.Current.CancellationToken);

            Assert.IsType<NotificationSendResult.Delivered>(result);
            var request = Assert.Single(stub.Requests);
            Assert.Equal(Url, request.Uri!.ToString());
            Assert.True(request.HasPolicy);
            Assert.Contains("\"blocks\"", request.Body, StringComparison.Ordinal);
            Assert.Contains("\"text\"", request.Body, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task RateLimited_RetriesAfterTheRequestedDelay()
    {
        var retry = Assert.IsType<NotificationSendResult.Retry>(
            await SendAsync(HttpStatusCode.TooManyRequests, "rate_limited", ("Retry-After", "120")));
        Assert.Equal(TimeSpan.FromSeconds(120), retry.After);
    }

    [Fact]
    public async Task RateLimitedUntilADate_RetriesAfterTheTimeLeftOnTheInjectedClock()
    {
        var clock = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(new DateTimeOffset(2020, 1, 1, 12, 0, 0, TimeSpan.Zero));
        var (sender, _, _, client) = Create(_ => Answer(HttpStatusCode.TooManyRequests, "rate_limited",
            ("Retry-After", "Wed, 01 Jan 2020 12:05:00 GMT")), clock);
        using (client)
        {
            var retry = Assert.IsType<NotificationSendResult.Retry>(
                await sender.SendAsync(Delivery(), new SlackTarget { Url = Url }, TestContext.Current.CancellationToken));
            Assert.Equal(TimeSpan.FromMinutes(5), retry.After);
        }
    }

    [Fact]
    public async Task ServerError_Retries() =>
        Assert.IsType<NotificationSendResult.Retry>(await SendAsync(HttpStatusCode.ServiceUnavailable));

    [Theory]
    [InlineData(HttpStatusCode.NotFound, "channel_not_found")]
    [InlineData(HttpStatusCode.Forbidden, "invalid_token")]
    [InlineData(HttpStatusCode.Gone, "channel_is_archived")]
    [InlineData(HttpStatusCode.BadRequest, "invalid_payload")]
    public async Task ErrorsThatCannotHeal_FailAtOnceWithSlacksCode(HttpStatusCode status, string code) =>
        Assert.Equal(code, Assert.IsType<NotificationSendResult.Permanent>(await SendAsync(status, code)).Reason);

    [Fact]
    public async Task OtherClientErrors_FailWithTheStatus() =>
        Assert.Contains("418", Assert.IsType<NotificationSendResult.Permanent>(await SendAsync((HttpStatusCode)418, "")).Reason);

    [Fact]
    public async Task AHostileBody_IsBoundedAndClean()
    {
        var body = "<html>\r\n" + new string('x', 10_000) + "\u001b[31m</html>";

        var reason = Assert.IsType<NotificationSendResult.Permanent>(await SendAsync(HttpStatusCode.BadRequest, body)).Reason;

        Assert.True(reason.Length <= 100);
        Assert.DoesNotContain(reason, char.IsControl);
    }

    [Fact]
    public async Task ATargetWithoutAUrl_FailsAtOnce() =>
        Assert.IsType<NotificationSendResult.Permanent>(await SendAsync(HttpStatusCode.OK, url: null));

    [Fact]
    public async Task ARotatedUrl_IsUsedByTheNextAttempt()
    {
        const string rotated = "https://hooks.slack.com/services/T0ABC/B0DEF/rotated456";
        var (sender, stub, _, client) = Create(_ => Answer(HttpStatusCode.OK));
        using (client)
        {
            var delivery = Delivery();
            await sender.SendAsync(delivery, new SlackTarget { Url = rotated }, TestContext.Current.CancellationToken);
            Assert.Equal(rotated, Assert.Single(stub.Requests).Uri!.ToString());
        }
    }

    [Fact]
    public async Task ADestinationThePolicyRefuses_IsRetriedWithoutContactingSlack()
    {
        using (var scope = _provider.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
            (await db.WebhookDestinationPolicyStates.SingleAsync(TestContext.Current.CancellationToken)).JsonPublicMode = WebhookPublicMode.ListedPublic;
            await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        }
        var (sender, stub, _, client) = Create(_ => Answer(HttpStatusCode.OK));
        using (client)
        {
            var result = await sender.SendAsync(Delivery(), new SlackTarget { Url = Url }, TestContext.Current.CancellationToken);

            var retry = Assert.IsType<NotificationSendResult.Retry>(result);
            Assert.DoesNotContain("xyz123token", retry.Error, StringComparison.Ordinal);
            Assert.Empty(stub.Requests);
        }
    }
}
