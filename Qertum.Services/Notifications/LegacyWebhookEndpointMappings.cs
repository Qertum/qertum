using FluentValidation;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Qertum.Services.Auth;
using Qertum.Services.Webhooks;

namespace Qertum.Services;

/// <summary>
/// <c>/v1/webhooks</c>, the 1.0 shape kept until 2.0: a 1.0 webhook is a notification subscription with exactly one
/// target, a webhook. Other subscriptions are invisible here; every change goes through
/// <see cref="INotificationService"/>, so it is audited like any subscription change.
/// </summary>
internal static class LegacyWebhookEndpointMappings
{
    /// <summary>RFC 9745 structured date of the deprecation: 2026-12-01T00:00:00Z.</summary>
    internal const string DeprecatedSince = "@1796083200";

    private const string MultiTarget =
        "This subscription has more than one target; manage it with /v1/notifications/subscriptions.";

    public static RouteGroupBuilder MapLegacyWebhookApi(this RouteGroupBuilder v1)
    {
        var group = v1.MapGroup("/webhooks").RequireAuthorization(AppPermissions.SettingsEdit);
        // RFC 9745: deprecated since 1.1.0 (1 December 2026), removed in 2.0; RFC 8288 link to the successor.
        group.AddEndpointFilter(async (context, next) =>
        {
            var headers = context.HttpContext.Response.Headers;
            headers["Deprecation"] = DeprecatedSince;
            headers.Append("Link", "</v1/notifications/subscriptions>; rel=\"successor-version\"");
            return await next(context);
        });

        group.MapGet("/", async (INotificationService notifications, CancellationToken cancellationToken) =>
            Results.Ok((await notifications.GetAllAsync(NotificationChannelKind.Webhook, cancellationToken))
                .Select(AsWebhook).OfType<Webhook>().ToList()));

        group.MapGet("/{id:guid}", async (Guid id, INotificationService notifications, CancellationToken cancellationToken) =>
        {
            var webhook = AsWebhook(await notifications.GetByIdAsync(new NotificationSubscriptionId(id), cancellationToken));
            return webhook is null ? ApiProblem.NotFound() : Results.Ok(webhook);
        });

        group.MapPost("/", async (
            SaveWebhookRequest request,
            IValidator<SaveWebhookRequest> validator,
            INotificationService notifications,
            IWebhookDestinationPolicyService destinations,
            HttpContext httpContext, IIdentityClaimsMapper claimsMapper,
            CancellationToken cancellationToken) =>
        {
            if (await ValidateAsync(request, validator, destinations, cancellationToken) is { } refused)
                return refused;

            var created = await notifications.CreateAsync(ToRequest(request, targetId: null),
                claimsMapper.GetName(httpContext.User), cancellationToken);
            return Results.Created($"/v1/webhooks/{created.Id}", AsWebhook(created));
        });

        group.MapPut("/{id:guid}", async (
            Guid id,
            SaveWebhookRequest request,
            IValidator<SaveWebhookRequest> validator,
            INotificationService notifications,
            IWebhookDestinationPolicyService destinations,
            HttpContext httpContext, IIdentityClaimsMapper claimsMapper,
            CancellationToken cancellationToken) =>
        {
            if (await ValidateAsync(request, validator, destinations, cancellationToken) is { } refused)
                return refused;

            var key = new NotificationSubscriptionId(id);
            var existing = await notifications.GetByIdAsync(key, cancellationToken);
            if (existing is null)
                return ApiProblem.NotFound();
            if (existing is not { Targets: [WebhookTarget target] })
                return ApiProblem.Conflict(MultiTarget);

            // The fields and the one target are changed separately, never by replacing the target set: a target
            // another caller added meanwhile is not silently removed. Secret null = keep, "" = clear.
            var performedBy = claimsMapper.GetName(httpContext.User);
            var fields = ToRequest(request, target.Id.Value);
            if (await notifications.UpdateAsync(key, new SaveNotificationSubscriptionRequest
                {
                    Name = fields.Name, Family = fields.Family, EventsJson = fields.EventsJson, IsEnabled = fields.IsEnabled, Targets = null
                }, performedBy, cancellationToken) is null ||
                await notifications.UpdateTargetAsync(key, target.Id, fields.Targets![0], performedBy, cancellationToken) is null)
                return ApiProblem.NotFound();

            var updated = await notifications.GetByIdAsync(key, cancellationToken);
            return AsWebhook(updated) is { } webhook ? Results.Ok(webhook) : ApiProblem.Conflict(MultiTarget);
        });

        group.MapDelete("/{id:guid}", async (Guid id, INotificationService notifications, HttpContext httpContext,
            IIdentityClaimsMapper claimsMapper, CancellationToken cancellationToken) =>
        {
            var key = new NotificationSubscriptionId(id);
            var existing = await notifications.GetByIdAsync(key, cancellationToken);
            if (existing is null)
                return ApiProblem.NotFound();
            if (AsWebhook(existing) is null)
                return ApiProblem.Conflict(MultiTarget);
            return await notifications.DeleteAsync(key, claimsMapper.GetName(httpContext.User), cancellationToken)
                ? Results.NoContent()
                : ApiProblem.NotFound();
        });

        return v1;
    }

    private static async Task<IResult?> ValidateAsync(SaveWebhookRequest request, IValidator<SaveWebhookRequest> validator,
        IWebhookDestinationPolicyService destinations, CancellationToken cancellationToken)
    {
        var validation = await validator.ValidateAsync(request, cancellationToken);
        if (!validation.IsValid)
            return Results.ValidationProblem(validation.ToErrorDictionary());

        var destinationPolicy = await destinations.GetEffectiveAsync(cancellationToken);
        return destinations.CanSaveUrl(destinationPolicy, request.Url, out var destinationError)
            ? null
            : Results.ValidationProblem(new Dictionary<string, string[]> { ["Url"] = [destinationError!] });
    }

    private static SaveNotificationSubscriptionRequest ToRequest(SaveWebhookRequest request, Guid? targetId) => new()
    {
        Name = request.Name,
        Family = request.Family,
        EventsJson = request.EventsJson,
        IsEnabled = request.IsEnabled,
        Targets = [new SaveWebhookTargetRequest { Id = targetId, Url = request.Url, Secret = request.Secret, IsEnabled = request.IsEnabled }]
    };

    /// <summary>The 1.0 view of a subscription, or <see langword="null"/> when it is not exactly one webhook target.</summary>
    internal static Webhook? AsWebhook(NotificationSubscription? subscription) =>
        subscription is { Targets: [WebhookTarget target] }
            ? new Webhook
            {
                Id = new WebhookId(subscription.Id.Value),
                Name = subscription.Name,
                Url = target.Url,
                Family = subscription.Family,
                Secret = target.Secret,
                EventsJson = subscription.EventsJson,
                IsEnabled = subscription.IsEnabled && target.IsEnabled,
                CreatedAtUtc = subscription.CreatedAtUtc,
                UpdatedAtUtc = subscription.UpdatedAtUtc
            }
            : null;
}
