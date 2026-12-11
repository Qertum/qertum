using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.Extensions.Options;
using Qertum.Services;
using Qertum.Services.Webhooks;

namespace Qertum.QueueConsumer;

/// <summary>
/// Sends a Slack delivery: POST of a Block Kit message to the target's incoming-webhook URL, read from the target at
/// send time (rows keep no copy of the credential, so a retry after a rotation uses the new URL), checked against
/// the destination policy on every attempt and sent through <see cref="WebhookDestinationHttpHandler"/>.
/// </summary>
/// <remarks>
/// Slack answers 200 with <c>ok</c>, or an error code as plain text: 429 is retried after <c>Retry-After</c>, 5xx and
/// network failures with the usual backoff, and 400/403/404/410 (<c>invalid_payload</c>, <c>invalid_token</c>,
/// <c>channel_not_found</c>, <c>channel_is_archived</c>, <c>no_service</c>, …) fail at once with that code. Logs and
/// stored reasons never carry the URL.
/// </remarks>
internal sealed class SlackSender(
    HttpClient httpClient,
    IServiceScopeFactory serviceScopeFactory,
    IOptions<NotificationsOptions> notifications,
    ILogger<SlackSender> logger,
    TimeProvider? timeProvider = null) : INotificationSender
{
    private readonly TimeProvider _clock = timeProvider ?? TimeProvider.System;

    private const int ReasonMax = 100;

    public NotificationChannelKind Kind => NotificationChannelKind.Slack;

    public async Task<NotificationSendResult> SendAsync(NotificationDelivery delivery, NotificationTarget target,
        CancellationToken cancellationToken)
    {
        var url = ((SlackTarget)target).Url;
        if (string.IsNullOrEmpty(url))
            return new NotificationSendResult.Permanent("Slack URL missing");

        try
        {
            await using var scope = serviceScopeFactory.CreateAsyncScope();
            var policyService = scope.ServiceProvider.GetRequiredService<IWebhookDestinationPolicyService>();
            var policy = await policyService.GetEffectiveAsync(cancellationToken);
            if (!SlackWebhookUrl.TryParse(url, out _, out _) || !policyService.CanSaveUrl(policy, url, out _))
                return new NotificationSendResult.Retry("Slack is not allowed by the webhook destination policy.", null);

            var message = SlackMessageBuilder.Build(NotificationMessageRenderer.Render(delivery.Payload, notifications.Value.PublicWebUrl));
            using var content = new StringContent(message.ToJsonString(), Encoding.UTF8);
            content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
            using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = content };
            request.Options.Set(WebhookDestinationHttpHandler.PolicyKey, policy);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(10));
            using var response = await httpClient.SendAsync(request, cts.Token);
            var status = (int)response.StatusCode;

            if (response.IsSuccessStatusCode)
            {
                logger.LogInformation("Slack delivery {DeliveryId} delivered ({Event}).", delivery.Id, LogText.SingleLine(delivery.EventType));
                return new NotificationSendResult.Delivered();
            }

            var code = Clean(await ReadBoundedAsync(response, cts.Token));
            if (response.StatusCode == HttpStatusCode.TooManyRequests)
                return new NotificationSendResult.Retry("rate limited", RetryAfter(response), $"HTTP 429 {code}");
            if (status >= 500)
                return new NotificationSendResult.Retry($"HTTP {status}", null, $"HTTP {status} {code}");
            if (status is 400 or 403 or 404 or 410 && code.Length > 0)
                return new NotificationSendResult.Permanent(code, $"HTTP {status} {code}");
            return new NotificationSendResult.Permanent($"HTTP {status}", $"HTTP {status}");
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // The exception text may hold the request URL; store and log the type only.
            return new NotificationSendResult.Retry(ex.GetType().Name, null, ex.GetType().Name);
        }
    }

    private TimeSpan? RetryAfter(HttpResponseMessage response)
    {
        var now = _clock.GetUtcNow();
        return response.Headers.RetryAfter switch
        {
            { Delta: { } delta } => delta,
            { Date: { } date } when date > now => date - now,
            _ => null
        };
    }

    /// <summary>The start of the body only: Slack's codes are short, a proxy's error page is not.</summary>
    private static async Task<string> ReadBoundedAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        var buffer = new char[ReasonMax * 2];
        using var reader = new StreamReader(await response.Content.ReadAsStreamAsync(cancellationToken), Encoding.UTF8);
        var read = await reader.ReadBlockAsync(buffer, cancellationToken);
        return new string(buffer, 0, read);
    }

    /// <summary>A stored and logged reason: no control characters, trimmed, at most 100 characters.</summary>
    private static string Clean(string value)
    {
        var text = new string(value.Where(c => !char.IsControl(c)).ToArray()).Trim();
        return text.Length <= ReasonMax ? text : text[..ReasonMax];
    }
}
