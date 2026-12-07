using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Qertum.Services;
using Qertum.Services.Webhooks;

namespace Qertum.QueueConsumer;

/// <summary>
/// Sends a webhook delivery: POST of the event body to the resolved URL, checked against the destination policy on
/// every attempt, through <see cref="WebhookDestinationHttpHandler"/>. What a receiver sees is the 1.0 contract.
/// </summary>
internal sealed class WebhookSender(
    HttpClient httpClient,
    IServiceScopeFactory serviceScopeFactory,
    ILogger<WebhookSender> logger) : INotificationSender
{
    public NotificationChannelKind Kind => NotificationChannelKind.Webhook;

    public async Task<NotificationSendResult> SendAsync(NotificationDelivery delivery, NotificationTarget target,
        CancellationToken cancellationToken)
    {
        var webhook = (WebhookTarget)target;
        // Rows written before webhook event families shipped have no resolved URL.
        var targetUrl = string.IsNullOrWhiteSpace(delivery.ResolvedUrl) ? webhook.Url : delivery.ResolvedUrl;

        try
        {
            await using var scope = serviceScopeFactory.CreateAsyncScope();
            var policyService = scope.ServiceProvider.GetRequiredService<IWebhookDestinationPolicyService>();
            var policy = await policyService.GetEffectiveAsync(cancellationToken);
            string? reason = null;
            if (targetUrl.Length > 4000 || targetUrl.Contains('{') || targetUrl.Contains('}') ||
                !policyService.CanSaveUrl(policy, targetUrl, out reason))
                throw new HttpRequestException(reason ?? "Webhook destination is invalid or not allowed by policy.");

            // The body goes out as the payload's UTF-8 bytes with the same header StringContent sets, so the bytes the
            // signature covers are exactly the bytes sent (the 1.0 wire contract).
            using var content = new ByteArrayContent(Encoding.UTF8.GetBytes(delivery.Payload));
            content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
            using var request = new HttpRequestMessage(HttpMethod.Post, targetUrl) { Content = content };
            request.Options.Set(WebhookDestinationHttpHandler.PolicyKey, policy);
            request.Headers.Add("X-Webhook-Event", delivery.EventType);
            request.Headers.Add("X-Webhook-Delivery", delivery.Id.ToString());

            if (!string.IsNullOrEmpty(webhook.Secret))
                request.Headers.Add("X-Webhook-Signature", $"sha256={ComputeHmacSha256(webhook.Secret, delivery.Payload)}");

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(10));

            using var response = await httpClient.SendAsync(request, cts.Token);

            if (response.IsSuccessStatusCode)
            {
                logger.LogInformation("Webhook {DeliveryId} delivered to {Url} ({Event}).",
                    delivery.Id, LogText.UrlOrigin(targetUrl), LogText.SingleLine(delivery.EventType));
                return new NotificationSendResult.Delivered();
            }

            return new NotificationSendResult.Retry($"HTTP {(int)response.StatusCode}", null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            return new NotificationSendResult.Retry(ex.Message, null);
        }
    }

    private static string ComputeHmacSha256(string secret, string payload)
    {
        var hash = HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(payload));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
