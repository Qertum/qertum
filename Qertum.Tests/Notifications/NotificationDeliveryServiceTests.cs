using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Qertum.QueueConsumer;
using Qertum.Services;
using Qertum.Services.Webhooks;

namespace Qertum.Tests.Notifications;

// Records each request the fake HTTP endpoint receives, and lets the test decide the
// response per-request without needing a live HTTP server.
file sealed class RecordingHandler(Func<int, HttpStatusCode> responder) : HttpMessageHandler
{
    private int _callCount;
    public List<(string? EventHeader, string? DeliveryIdHeader, string? SignatureHeader, string? Body, string? Url, bool HasPolicy)> Requests { get; } = [];
    public List<(byte[] Bytes, string? ContentType)> Bodies { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
        if (request.Content is not null)
            Bodies.Add((await request.Content.ReadAsByteArrayAsync(cancellationToken), request.Content.Headers.ContentType?.ToString()));
        request.Headers.TryGetValues("X-Webhook-Event", out var eventValues);
        request.Headers.TryGetValues("X-Webhook-Delivery", out var deliveryValues);
        request.Headers.TryGetValues("X-Webhook-Signature", out var signatureValues);

        Requests.Add((eventValues?.FirstOrDefault(), deliveryValues?.FirstOrDefault(), signatureValues?.FirstOrDefault(),
            body, request.RequestUri?.ToString(), request.Options.TryGetValue(WebhookDestinationHttpHandler.PolicyKey, out _)));

        var callNumber = Interlocked.Increment(ref _callCount);
        return new HttpResponseMessage(responder(callNumber));
    }
}

public sealed class NotificationDeliveryServiceTests
{
    [Fact]
    public async Task SuccessfulDelivery_MarksDeliveredAndSignsPayload()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();

        var webhook = await scope.SeedWebhookAsync(secret: "top-secret");
        var delivery = await scope.SeedDeliveryAsync(webhook, payload: """{"event":"Issued"}""");

        var handler = new RecordingHandler(_ => HttpStatusCode.OK);
        await scope.RunOnePollAsync(handler, delivery.Id, ct);

        var result = await scope.GetDeliveryAsync(delivery.Id, ct);
        Assert.Equal("Delivered", result.Status);
        Assert.Equal(1, result.AttemptCount);

        var request = Assert.Single(handler.Requests);
        Assert.Equal("Issued", request.EventHeader);
        Assert.Equal(delivery.Id.ToString(), request.DeliveryIdHeader);
        Assert.Equal("""{"event":"Issued"}""", request.Body);

        var expectedSignature = "sha256=" + Convert.ToHexString(
            HMACSHA256.HashData(Encoding.UTF8.GetBytes("top-secret"), Encoding.UTF8.GetBytes(delivery.Payload))).ToLowerInvariant();
        Assert.Equal(expectedSignature, request.SignatureHeader);
    }

    [Fact]
    public async Task TheBodyIsThePayloadsUtf8BytesAndTheSignatureCoversExactlyThem()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();

        var webhook = await scope.SeedWebhookAsync(secret: "top-secret");
        const string payload = """{"event":"Issued","commonName":"pääsy.example","note":"€ ✓"}""";
        var delivery = await scope.SeedDeliveryAsync(webhook, payload: payload);

        var handler = new RecordingHandler(_ => HttpStatusCode.OK);
        await scope.RunOnePollAsync(handler, delivery.Id, ct);

        var (bytes, contentType) = Assert.Single(handler.Bodies);
        Assert.Equal(Encoding.UTF8.GetBytes(payload), bytes);
        Assert.Equal("application/json; charset=utf-8", contentType);
        var expectedSignature = "sha256=" + Convert.ToHexString(
            HMACSHA256.HashData(Encoding.UTF8.GetBytes("top-secret"), bytes)).ToLowerInvariant();
        Assert.Equal(expectedSignature, Assert.Single(handler.Requests).SignatureHeader);
    }

    [Fact]
    public async Task NoSecret_NoSignatureHeaderSent()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();

        var webhook = await scope.SeedWebhookAsync(secret: null);
        var delivery = await scope.SeedDeliveryAsync(webhook);

        var handler = new RecordingHandler(_ => HttpStatusCode.OK);
        await scope.RunOnePollAsync(handler, delivery.Id, ct);

        var request = Assert.Single(handler.Requests);
        Assert.Null(request.SignatureHeader);
    }

    [Fact]
    public async Task TransientFailure_SchedulesBackoffAndStaysPending()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();

        var webhook = await scope.SeedWebhookAsync();
        var delivery = await scope.SeedDeliveryAsync(webhook);

        var before = DateTime.UtcNow;
        var handler = new RecordingHandler(_ => HttpStatusCode.InternalServerError);
        await scope.RunOnePollAsync(handler, delivery.Id, ct);

        var result = await scope.GetDeliveryAsync(delivery.Id, ct);
        Assert.Equal("Pending", result.Status);
        Assert.Equal(1, result.AttemptCount);
        Assert.Equal("HTTP 500", result.LastErrorMessage);
        // Exponential backoff: min(2^1 * 30s, 24h) = 60s.
        Assert.InRange(result.NextAttemptAfterUtc, before.AddSeconds(59), before.AddSeconds(70));
    }

    [Fact]
    public async Task FifthFailedAttempt_PermanentlyFails()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();

        var webhook = await scope.SeedWebhookAsync();
        // Already failed 4 times; this poll's failure is the 5th (MaxRetries) attempt.
        var delivery = await scope.SeedDeliveryAsync(webhook, attemptCount: 4);

        var handler = new RecordingHandler(_ => HttpStatusCode.InternalServerError);
        await scope.RunOnePollAsync(handler, delivery.Id, ct);

        var result = await scope.GetDeliveryAsync(delivery.Id, ct);
        Assert.Equal("Failed", result.Status);
        Assert.Equal(5, result.AttemptCount);
    }

    [Fact]
    public async Task Metrics_CountDeliveredRetryAndFailedAttemptsByOutcome()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();
        var meters = MetricsRecorder.CreateMeterFactory();
        using var recorder = new MetricsRecorder(meters, OperationsMetrics.MeterName);
        using var metrics = new OperationsMetrics(meters);

        var webhook = await scope.SeedWebhookAsync();
        // One poll handles every due row, so each delivery is seeded just before its own poll.
        var delivered = await scope.SeedDeliveryAsync(webhook);
        await scope.RunOnePollAsync(new RecordingHandler(_ => HttpStatusCode.OK), delivered.Id, ct, metrics);

        var retrying = await scope.SeedDeliveryAsync(webhook);
        await scope.RunOnePollAsync(new RecordingHandler(_ => HttpStatusCode.InternalServerError), retrying.Id, ct, metrics);

        var failing = await scope.SeedDeliveryAsync(webhook, attemptCount: 4);
        await scope.RunOnePollAsync(new RecordingHandler(_ => HttpStatusCode.InternalServerError), failing.Id, ct, metrics);

        Assert.Equal(1, recorder.Sum("ca.webhook.deliveries", ("outcome", "delivered")));
        Assert.Equal(1, recorder.Sum("ca.webhook.deliveries", ("outcome", "retry")));
        Assert.Equal(1, recorder.Sum("ca.webhook.deliveries", ("outcome", "failed")));
    }

    [Fact]
    public async Task Metrics_CountDisabledWebhookAsFailed()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();
        var meters = MetricsRecorder.CreateMeterFactory();
        using var recorder = new MetricsRecorder(meters, OperationsMetrics.MeterName);
        using var metrics = new OperationsMetrics(meters);

        var webhook = await scope.SeedWebhookAsync(isEnabled: false);
        var delivery = await scope.SeedDeliveryAsync(webhook);

        await scope.RunOnePollAsync(new RecordingHandler(_ => HttpStatusCode.OK), delivery.Id, ct, metrics);

        Assert.Equal(1, recorder.Sum("ca.webhook.deliveries", ("outcome", "failed")));
    }

    [Fact]
    public async Task DisabledWebhook_DeliveryFailsWithoutHttpCall()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();

        var webhook = await scope.SeedWebhookAsync(isEnabled: false);
        var delivery = await scope.SeedDeliveryAsync(webhook);

        var handler = new RecordingHandler(_ => HttpStatusCode.OK);
        await scope.RunOnePollAsync(handler, delivery.Id, ct);

        var result = await scope.GetDeliveryAsync(delivery.Id, ct);
        Assert.Equal("Failed", result.Status);
        Assert.Equal("Webhook is disabled.", result.LastErrorMessage);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task ResolvedUrlIsCheckedAndUsedInsteadOfWebhookUrl()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();
        var webhook = await scope.SeedWebhookAsync(url: "http://127.0.0.1/private");
        var delivery = await scope.SeedDeliveryAsync(webhook, resolvedUrl: "https://hook.invalid/event/issued");
        var handler = new RecordingHandler(_ => HttpStatusCode.OK);

        await scope.RunOnePollAsync(handler, delivery.Id, ct);

        Assert.Equal("Delivered", (await scope.GetDeliveryAsync(delivery.Id, ct)).Status);
        var request = Assert.Single(handler.Requests);
        Assert.Equal("https://hook.invalid/event/issued", request.Url);
        Assert.True(request.HasPolicy);
    }

    [Theory]
    [InlineData("http://127.0.0.1/private")]
    [InlineData("https://hook.invalid/{unresolved}")]
    [InlineData("https://hook.invalid/partial#fragment")]
    public async Task RejectedResolvedUrlConsumesAnAttemptWithoutSending(string resolvedUrl)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();
        var webhook = await scope.SeedWebhookAsync();
        var delivery = await scope.SeedDeliveryAsync(webhook, resolvedUrl: resolvedUrl);
        var handler = new RecordingHandler(_ => HttpStatusCode.OK);

        await scope.RunOnePollAsync(handler, delivery.Id, ct);

        var result = await scope.GetDeliveryAsync(delivery.Id, ct);
        Assert.Equal("Pending", result.Status);
        Assert.Equal(1, result.AttemptCount);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task OversizedTemplateExpansionFailsWithoutSendingATruncatedUrl()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();
        var template = "https://hook.invalid/?a=" + new string('x', 1000) +
            string.Concat(Enumerable.Repeat("&n={resourceName}", 12));
        var resolvedUrl = WebhookUrlTemplate.Resolve(template,
            new Dictionary<string, string?> { ["resourceName"] = new string('y', 256) });
        var webhook = await scope.SeedWebhookAsync(url: template);
        var delivery = await scope.SeedDeliveryAsync(webhook, resolvedUrl: resolvedUrl);
        var handler = new RecordingHandler(_ => HttpStatusCode.OK);

        await scope.RunOnePollAsync(handler, delivery.Id, ct);

        var result = await scope.GetDeliveryAsync(delivery.Id, ct);
        Assert.Equal("Pending", result.Status);
        Assert.Equal(1, result.AttemptCount);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task ChangedPolicyBlocksNextAttempt()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();
        var webhook = await scope.SeedWebhookAsync();
        var delivery = await scope.SeedDeliveryAsync(webhook);
        var handler = new RecordingHandler(_ => HttpStatusCode.InternalServerError);

        await scope.RunOnePollAsync(handler, delivery.Id, ct);
        Assert.Single(handler.Requests);
        await scope.SetPublicModeAsync(WebhookPublicMode.ListedPublic);
        await scope.MakeDueAsync(delivery.Id);
        await scope.RunOnePollAsync(handler, delivery.Id, ct);

        Assert.Single(handler.Requests);
        var result = await scope.GetDeliveryAsync(delivery.Id, ct);
        Assert.Equal(2, result.AttemptCount);
        Assert.Equal("Pending", result.Status);
    }

    // Wraps a SQLite-backed NotificationDeliveryService: seeds rows through one DbContext,
    // drives one poll cycle of the real service (via the inherited
    // BackgroundService.StartAsync/StopAsync) concurrently with polling reads from
    // another, and reads results back through a fresh DbContext (matching the real
    // deployment, where the service and readers use separate scopes).
    //
    // Uses SQLite's named shared-cache in-memory mode (a connection *string*, not one
    // shared live SqliteConnection object) so each DbContext opens its own connection
    // and concurrent access goes through SQLite's normal cross-connection locking
    // instead of two DbContexts racing to use a single native connection handle
    // (which throws "database is locked" under the polling in RunOnePollAsync below).
    private sealed class FixedSender(NotificationSendResult result, NotificationChannelKind kind = NotificationChannelKind.Webhook)
        : INotificationSender
    {
        public NotificationChannelKind Kind => kind;

        public Task<NotificationSendResult> SendAsync(NotificationDelivery delivery, NotificationTarget target,
            CancellationToken cancellationToken) => Task.FromResult(result);
    }

    [Fact]
    public async Task RetryAfterLongerThanBackoffIsHonoured()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();
        var delivery = await scope.SeedDeliveryAsync(await scope.SeedWebhookAsync());

        await scope.RunOnePollAsync([new FixedSender(new NotificationSendResult.Retry("HTTP 429", TimeSpan.FromHours(2)))],
            delivery.Id, ct);

        var result = await scope.GetDeliveryAsync(delivery.Id, ct);
        Assert.Equal("Pending", result.Status);
        Assert.Equal(1, result.AttemptCount);
        Assert.Equal("HTTP 429", result.LastErrorMessage);
        Assert.True(result.NextAttemptAfterUtc >= DateTime.UtcNow.AddHours(2).AddMinutes(-1));
    }

    [Fact]
    public async Task PermanentResultFailsAtOnce()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();
        var delivery = await scope.SeedDeliveryAsync(await scope.SeedWebhookAsync());

        await scope.RunOnePollAsync([new FixedSender(new NotificationSendResult.Permanent("channel_not_found"))], delivery.Id, ct);

        var result = await scope.GetDeliveryAsync(delivery.Id, ct);
        Assert.Equal("Failed", result.Status);
        Assert.Equal(1, result.AttemptCount);
        Assert.Equal("channel_not_found", result.LastErrorMessage);
    }

    [Fact]
    public async Task DeliveredWithANoteRecordsTheNote()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();
        var delivery = await scope.SeedDeliveryAsync(await scope.SeedWebhookAsync());

        await scope.RunOnePollAsync([new FixedSender(new NotificationSendResult.Delivered("Rejected: x@example.test"))], delivery.Id, ct);

        var result = await scope.GetDeliveryAsync(delivery.Id, ct);
        Assert.Equal("Delivered", result.Status);
        Assert.Equal("Rejected: x@example.test", result.LastErrorMessage);
    }

    [Fact]
    public async Task DuplicateSenderKindFailsStartup()
    {
        await using var scope = await WebhookTestScope.CreateAsync();
        var ok = new FixedSender(new NotificationSendResult.Delivered());

        var error = Assert.Throws<InvalidOperationException>(() => scope.CreateService([ok, ok]));
        Assert.Contains("Webhook", error.Message);
    }

    [Fact]
    public async Task MetricsCarryTheChannelTag()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();
        var meters = MetricsRecorder.CreateMeterFactory();
        using var recorder = new MetricsRecorder(meters, OperationsMetrics.MeterName);
        using var metrics = new OperationsMetrics(meters);
        var delivery = await scope.SeedDeliveryAsync(await scope.SeedWebhookAsync());

        await scope.RunOnePollAsync(new RecordingHandler(_ => HttpStatusCode.OK), delivery.Id, ct, metrics);

        Assert.Equal(1, recorder.Sum("ca.webhook.deliveries", ("outcome", "delivered"), ("channel", "webhook")));
    }

    private sealed class ThrowingSender(Exception exception, NotificationChannelKind kind) : INotificationSender
    {
        public NotificationChannelKind Kind => kind;

        public Task<NotificationSendResult> SendAsync(NotificationDelivery delivery, NotificationTarget target,
            CancellationToken cancellationToken) => throw exception;
    }

    private sealed class ListLogger : ILogger<NotificationDeliveryService>
    {
        public List<string> Lines { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            lock (Lines) Lines.Add(formatter(state, exception) + " " + exception?.Message);
        }
    }

    [Fact]
    public async Task ASenderThatThrowsCountsAsARetryAndTheRestOfTheBatchIsSaved()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();
        var webhook = await scope.SeedDeliveryAsync(await scope.SeedWebhookAsync());
        var email = await scope.SeedEmailDeliveryAsync();

        await scope.RunOnePollAsync(
            [new FixedSender(new NotificationSendResult.Delivered()),
             new ThrowingSender(new InvalidOperationException("TLS handshake failed"), NotificationChannelKind.Email)],
            email.Id, ct);

        Assert.Equal("Delivered", (await scope.GetDeliveryAsync(webhook.Id, ct)).Status);
        var failed = await scope.GetDeliveryAsync(email.Id, ct);
        Assert.Equal(("Pending", 1, "TLS handshake failed"), (failed.Status, failed.AttemptCount, failed.LastErrorMessage));
    }

    [Fact]
    public async Task TheLogCarriesTheLogTextNeverTheStoredReason()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();
        var delivery = await scope.SeedDeliveryAsync(await scope.SeedWebhookAsync());
        var logger = new ListLogger();

        await scope.RunOnePollAsync(
            [new FixedSender(new NotificationSendResult.Permanent("Rejected: gone@example.com", "Rejected: 1 recipient(s)"))],
            delivery.Id, ct, logger: logger);

        Assert.Equal("Rejected: gone@example.com", (await scope.GetDeliveryAsync(delivery.Id, ct)).LastErrorMessage);
        Assert.DoesNotContain(logger.Lines, l => l.Contains("gone@example.com", StringComparison.Ordinal));
        Assert.Contains(logger.Lines, l => l.Contains("Rejected: 1 recipient(s)", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ADisabledTargetInAnEnabledSubscriptionFailsWithoutAnAttempt()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();
        var delivery = await scope.SeedDeliveryAsync(await scope.SeedWebhookAsync(targetEnabled: false));
        var handler = new RecordingHandler(_ => HttpStatusCode.OK);

        await scope.RunOnePollAsync(handler, delivery.Id, ct);

        var result = await scope.GetDeliveryAsync(delivery.Id, ct);
        Assert.Equal(("Failed", 0, "Webhook is disabled."), (result.Status, result.AttemptCount, result.LastErrorMessage));
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task AnEmailRowIsRefusedInEmailTerms()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();
        var delivery = await scope.SeedEmailDeliveryAsync(targetEnabled: false);

        await scope.RunOnePollAsync([new FixedSender(new NotificationSendResult.Delivered(), NotificationChannelKind.Email)], delivery.Id, ct);

        Assert.Equal("Email target is disabled.", (await scope.GetDeliveryAsync(delivery.Id, ct)).LastErrorMessage);
    }

    private sealed class BlockingSender(NotificationChannelKind kind, TaskCompletionSource release) : INotificationSender
    {
        public NotificationChannelKind Kind => kind;

        public async Task<NotificationSendResult> SendAsync(NotificationDelivery delivery, NotificationTarget target,
            CancellationToken cancellationToken)
        {
            await release.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
            return new NotificationSendResult.Delivered();
        }
    }

    [Fact]
    public async Task ASlowChannelDoesNotHoldBackAnother()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await WebhookTestScope.CreateAsync();
        var email = await scope.SeedEmailDeliveryAsync();          // older, so first in a shared batch
        var webhook = await scope.SeedDeliveryAsync(await scope.SeedWebhookAsync());
        var release = new TaskCompletionSource();

        try
        {
            // Returns once the webhook row is saved, while the email send is still blocked.
            await scope.RunOnePollAsync(
                [new FixedSender(new NotificationSendResult.Delivered()), new BlockingSender(NotificationChannelKind.Email, release)],
                webhook.Id, ct);

            Assert.Equal("Delivered", (await scope.GetDeliveryAsync(webhook.Id, ct)).Status);
            Assert.Equal("Pending", (await scope.GetDeliveryAsync(email.Id, ct)).Status);
        }
        finally
        {
            release.TrySetResult();
        }
    }

    // The anchor connection just keeps the shared in-memory DB alive for the test.
    private sealed class WebhookTestScope(SqliteConnection anchorConnection, IServiceScopeFactory scopeFactory) : IAsyncDisposable, IDisposable
    {
        public static async Task<WebhookTestScope> CreateAsync()
        {
            var connectionString = $"Data Source=file:webhooktest_{Guid.NewGuid():N};Mode=Memory;Cache=Shared";

            var anchorConnection = new SqliteConnection(connectionString);
            await anchorConnection.OpenAsync();

            var services = new ServiceCollection();
            services.AddSingleton<IDataProtectionProvider>(new EphemeralDataProtectionProvider());
            services.AddScoped(sp =>
            {
                var options = new DbContextOptionsBuilder<CertificateRequestDbContext>().UseSqlite(connectionString).Options;
                return new CertificateRequestDbContext(options, sp.GetRequiredService<IDataProtectionProvider>());
            });
            services.AddScoped<IWebhookDestinationPolicyService, WebhookDestinationPolicyService>();
            var provider = services.BuildServiceProvider();

            await using (var scope = provider.CreateAsyncScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
                await db.Database.EnsureCreatedAsync();
                db.WebhookDestinationPolicyStates.Add(new WebhookDestinationPolicyState
                {
                    Id = 1, Initialized = true, JsonPublicMode = WebhookPublicMode.AnyPublic
                });
                await db.SaveChangesAsync();
            }

            return new WebhookTestScope(anchorConnection, provider.GetRequiredService<IServiceScopeFactory>());
        }

        public async Task<WebhookTarget> SeedWebhookAsync(string? secret = "shared-secret", bool isEnabled = true,
            string url = "http://webhook.invalid/receive", bool targetEnabled = true)
        {
            await using var scope = scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
            var (_, target) = await Notifications.NotificationSeed.WebhookSubscriptionAsync(db,
                WebhookEventFamily.CertificateRequest, url, """["Issued"]""", secret, subscriptionEnabled: isEnabled,
                targetEnabled: targetEnabled);
            return target;
        }

        public async Task<NotificationDelivery> SeedDeliveryAsync(WebhookTarget target, string payload = """{"event":"Issued"}""",
            int attemptCount = 0, string? resolvedUrl = null)
        {
            await using var scope = scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
            var delivery = new NotificationDelivery
            {
                Id = Guid.NewGuid(),
                SubscriptionId = target.SubscriptionId,
                TargetId = target.Id,
                Channel = NotificationChannelKind.Webhook,
                EventType = "Issued",
                Payload = payload,
                ResolvedUrl = resolvedUrl,
                Status = "Pending",
                AttemptCount = attemptCount,
                NextAttemptAfterUtc = DateTime.UtcNow.AddSeconds(-1),
                CreatedAtUtc = DateTime.UtcNow
            };
            db.NotificationDeliveries.Add(delivery);
            await db.SaveChangesAsync();
            return delivery;
        }

        public async Task<NotificationDelivery> SeedEmailDeliveryAsync(bool targetEnabled = true)
        {
            await using var scope = scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
            var (subscription, target) = await Notifications.NotificationSeed.EmailSubscriptionAsync(db,
                WebhookEventFamily.CertificateRequest, ["pki@example.com"], targetEnabled: targetEnabled);
            var delivery = Notifications.NotificationSeed.Delivery(subscription, target);
            db.NotificationDeliveries.Add(delivery);
            await db.SaveChangesAsync();
            return delivery;
        }

        public async Task<NotificationDelivery> GetDeliveryAsync(Guid id, CancellationToken ct)
        {
            await using var scope = scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
            return await db.NotificationDeliveries.SingleAsync(d => d.Id == id, ct);
        }

        public async Task SetPublicModeAsync(WebhookPublicMode mode)
        {
            await using var scope = scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
            var state = await db.WebhookDestinationPolicyStates.SingleAsync();
            state.JsonPublicMode = mode;
            await db.SaveChangesAsync();
        }

        public async Task MakeDueAsync(Guid id)
        {
            await using var scope = scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
            var delivery = await db.NotificationDeliveries.SingleAsync(d => d.Id == id);
            delivery.NextAttemptAfterUtc = DateTime.UtcNow.AddSeconds(-1);
            await db.SaveChangesAsync();
        }

        public NotificationDeliveryService CreateService(INotificationSender[] senders, OperationsMetrics? metrics = null,
            ILogger<NotificationDeliveryService>? logger = null) =>
            new(scopeFactory, logger ?? NullLogger<NotificationDeliveryService>.Instance,
                Microsoft.Extensions.Options.Options.Create(new WebhookDeliveryOptions { DeliveryPollIntervalSeconds = 60 }),
                senders, metrics);

        // Starts the real NotificationDeliveryService with a slow poll interval (so it only
        // scans once during the test window below), waits for the seeded delivery row
        // to change, then stops it.
        public async Task RunOnePollAsync(HttpMessageHandler handler, Guid deliveryId, CancellationToken ct,
            OperationsMetrics? metrics = null)
        {
            using var httpClient = new HttpClient(handler);
            await RunOnePollAsync([new WebhookSender(httpClient, scopeFactory, NullLogger<WebhookSender>.Instance)],
                deliveryId, ct, metrics);
        }

        public async Task RunOnePollAsync(INotificationSender[] senders, Guid deliveryId, CancellationToken ct,
            OperationsMetrics? metrics = null, ILogger<NotificationDeliveryService>? logger = null)
        {
            var service = CreateService(senders, metrics, logger);

            var initial = await GetDeliveryAsync(deliveryId, ct);

            await service.StartAsync(ct);
            try
            {
                var deadline = DateTime.UtcNow.AddSeconds(5);
                while (DateTime.UtcNow < deadline)
                {
                    try
                    {
                        var current = await GetDeliveryAsync(deliveryId, ct);
                        if (current.AttemptCount != initial.AttemptCount || current.Status != initial.Status)
                            return;
                    }
                    catch (SqliteException)
                    {
                        // Transient contention against the shared in-memory connection while
                        // the service's own poll is mid-write; just retry.
                    }

                    await Task.Delay(20, ct);
                }

                throw new TimeoutException($"Delivery {deliveryId} did not change state within the test timeout.");
            }
            finally
            {
                await service.StopAsync(ct);
            }
        }

        // Also IDisposable, so `using` works and the scope is seen as the owner of what it disposes.
        public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();

        public async ValueTask DisposeAsync() => await anchorConnection.DisposeAsync();
    }
}
