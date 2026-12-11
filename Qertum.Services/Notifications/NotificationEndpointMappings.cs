using FluentValidation;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Qertum.Services.Auth;
using Qertum.Services.Validators;
using Qertum.Services.Webhooks;

namespace Qertum.Services;

/// <summary><c>/v1/notifications</c>: subscriptions with their targets, test sends, delivery history, channel status.</summary>
internal static class NotificationEndpointMappings
{
    public static RouteGroupBuilder MapNotificationApi(this RouteGroupBuilder v1)
    {
        var group = v1.MapGroup("/notifications").RequireAuthorization(AppPermissions.SettingsEdit);
        var subscriptions = group.MapGroup("/subscriptions");

        subscriptions.MapGet("/", async (NotificationChannelKind? channel, INotificationService notifications,
            CancellationToken cancellationToken) => Results.Ok(await notifications.GetAllAsync(channel, cancellationToken)));

        subscriptions.MapGet("/{id:guid}", async (Guid id, INotificationService notifications, CancellationToken cancellationToken) =>
            await notifications.GetByIdAsync(new NotificationSubscriptionId(id), cancellationToken) is { } found
                ? Results.Ok(found)
                : ApiProblem.NotFound());

        subscriptions.MapPost("/", async (
            SaveNotificationSubscriptionRequest request,
            IValidator<SaveNotificationSubscriptionRequest> validator,
            IWebhookDestinationPolicyService destinations,
            INotificationService notifications,
            HttpContext httpContext, IIdentityClaimsMapper claimsMapper,
            CancellationToken cancellationToken) =>
        {
            if (await ValidateAsync(request, validator, destinations, new HashSet<Guid>(), cancellationToken) is { } refused)
                return refused;

            var created = await notifications.CreateAsync(request, claimsMapper.GetName(httpContext.User), cancellationToken);
            return Results.Created($"/v1/notifications/subscriptions/{created.Id}", created);
        });

        subscriptions.MapPut("/{id:guid}", async (
            Guid id,
            SaveNotificationSubscriptionRequest request,
            IValidator<SaveNotificationSubscriptionRequest> validator,
            IWebhookDestinationPolicyService destinations,
            INotificationService notifications,
            IEnumerable<INotificationChannel> channels,
            HttpContext httpContext, IIdentityClaimsMapper claimsMapper,
            CancellationToken cancellationToken) =>
        {
            var key = new NotificationSubscriptionId(id);
            var existing = await notifications.GetByIdAsync(key, cancellationToken);
            if (existing is null) return ApiProblem.NotFound();
            var storedSlack = existing.Targets.OfType<SlackTarget>().Select(t => t.Id.Value).ToHashSet();
            if (await ValidateAsync(request, validator, destinations, storedSlack, cancellationToken) is { } refused)
                return refused;

            if (request.Targets is null)
            {
                // Fields only: the stored targets must still fit the (possibly new) family, e.g. no certificate
                // contact outside Notice, no placeholder the family does not carry.
                var errors = new Dictionary<string, string[]>();
                for (var i = 0; i < existing.Targets.Count; i++)
                {
                    foreach (var (property, message) in SaveNotificationSubscriptionRequestValidator.ValidateTarget(
                                 AsRequest(existing.Targets[i]), request.Family, channels, checkAvailability: false))
                        errors[$"Targets[{i}]{(property.Length == 0 ? "" : "." + property)}"] = [message];
                }

                if (errors.Count > 0) return Results.ValidationProblem(errors);
            }

            var updated = await notifications.UpdateAsync(key, request, claimsMapper.GetName(httpContext.User), cancellationToken);
            return updated is null ? ApiProblem.NotFound() : Results.Ok(updated);
        });

        subscriptions.MapDelete("/{id:guid}", async (Guid id, INotificationService notifications, HttpContext httpContext,
            IIdentityClaimsMapper claimsMapper, CancellationToken cancellationToken) =>
            await notifications.DeleteAsync(new NotificationSubscriptionId(id), claimsMapper.GetName(httpContext.User), cancellationToken)
                ? Results.NoContent()
                : ApiProblem.NotFound());

        subscriptions.MapPost("/{id:guid}/targets", async (
            Guid id,
            SaveNotificationTargetRequest request,
            IWebhookDestinationPolicyService destinations,
            INotificationService notifications,
            IEnumerable<INotificationChannel> channels,
            HttpContext httpContext, IIdentityClaimsMapper claimsMapper,
            CancellationToken cancellationToken) =>
        {
            var key = new NotificationSubscriptionId(id);
            var subscription = await notifications.GetByIdAsync(key, cancellationToken);
            if (subscription is null) return ApiProblem.NotFound();
            if (subscription.Targets.Count >= SaveNotificationSubscriptionRequestValidator.MaxTargets)
                return ApiProblem.BadRequest($"A subscription has at most {SaveNotificationSubscriptionRequestValidator.MaxTargets} targets.");
            if (request is SaveSlackTargetRequest { Url: null })
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["Url"] = [SlackUrlRequired] });
            if (await ValidateTargetAsync(request, subscription.Family, channels, destinations, cancellationToken) is { } refused)
                return refused;

            var added = await notifications.AddTargetAsync(key, request, claimsMapper.GetName(httpContext.User), cancellationToken);
            return added is null
                ? ApiProblem.NotFound()
                : Results.Created($"/v1/notifications/subscriptions/{id}/targets/{added.Id}", added);
        });

        subscriptions.MapPut("/{id:guid}/targets/{targetId:guid}", async (
            Guid id,
            Guid targetId,
            SaveNotificationTargetRequest request,
            IWebhookDestinationPolicyService destinations,
            INotificationService notifications,
            IEnumerable<INotificationChannel> channels,
            HttpContext httpContext, IIdentityClaimsMapper claimsMapper,
            CancellationToken cancellationToken) =>
        {
            var key = new NotificationSubscriptionId(id);
            var subscription = await notifications.GetByIdAsync(key, cancellationToken);
            var target = subscription?.Targets.FirstOrDefault(t => t.Id.Value == targetId);
            if (subscription is null || target is null) return ApiProblem.NotFound();
            if (request.Channel is { } channel && channel != target.Channel)
                return ApiProblem.BadRequest("A target's channel cannot change; remove it and add another.");
            // The route names the target, so a Slack body without id or URL means "keep the URL", not "new target".
            if (request is SaveSlackTargetRequest { Id: null } slack)
                request = new SaveSlackTargetRequest { Id = targetId, Url = slack.Url, IsEnabled = slack.IsEnabled };
            if (await ValidateTargetAsync(request, subscription.Family, channels, destinations, cancellationToken) is { } refused)
                return refused;

            var updated = await notifications.UpdateTargetAsync(key, target.Id, request, claimsMapper.GetName(httpContext.User), cancellationToken);
            return updated is null ? ApiProblem.NotFound() : Results.Ok(updated);
        });

        subscriptions.MapDelete("/{id:guid}/targets/{targetId:guid}", async (Guid id, Guid targetId, INotificationService notifications,
            HttpContext httpContext, IIdentityClaimsMapper claimsMapper, CancellationToken cancellationToken) =>
            await notifications.RemoveTargetAsync(new NotificationSubscriptionId(id), new NotificationTargetId(targetId),
                claimsMapper.GetName(httpContext.User), cancellationToken)
                ? Results.NoContent()
                : ApiProblem.NotFound());

        subscriptions.MapPost("/{id:guid}/test", async (Guid id, SendNotificationTestRequest? request,
            INotificationService notifications, HttpContext httpContext, IIdentityClaimsMapper claimsMapper,
            CancellationToken cancellationToken) =>
        {
            var key = new NotificationSubscriptionId(id);
            var subscription = await notifications.GetByIdAsync(key, cancellationToken);
            if (subscription is null ||
                (request?.TargetId is { } targetId && subscription.Targets.All(t => t.Id.Value != targetId)))
                return ApiProblem.NotFound();

            var queued = await notifications.SendTestAsync(key,
                request?.TargetId is { } one ? new NotificationTargetId(one) : null,
                claimsMapper.GetName(httpContext.User), cancellationToken);
            return Results.Accepted(value: new SendNotificationTestResponse(queued));
        });

        group.MapGet("/deliveries", async (Guid? subscriptionId, NotificationChannelKind? channel, int? skip, int? take,
            INotificationService notifications, CancellationToken cancellationToken) =>
        {
            var rows = await notifications.GetDeliveriesAsync(
                subscriptionId is { } sid ? new NotificationSubscriptionId(sid) : null, channel, skip ?? 0, take ?? 50, cancellationToken);
            return Results.Ok(rows.Select(d => new NotificationDeliveryResponse(d.Id, d.SubscriptionId, d.TargetId, d.Channel,
                d.EventType, d.ResourceName, d.Status, d.AttemptCount, d.NextAttemptAfterUtc, d.LastErrorMessage, d.CreatedAtUtc)).ToList());
        });

        group.MapGet("/channels", (IEnumerable<INotificationChannel> channels) =>
            Results.Ok(channels.OrderBy(c => c.Kind).Select(c => c.GetStatus()).ToList()));

        return v1;
    }

    private const string SlackUrlRequired = "A Slack target needs its incoming-webhook URL.";

    /// <summary>
    /// The destination policy refusal for a Slack URL names the origin to allow, never the URL (it is the credential).
    /// </summary>
    private const string SlackNotAllowed =
        "The webhook destination policy does not allow Slack: add a rule for https://hooks.slack.com (port 443).";

    /// <param name="storedSlack">
    /// Ids of the subscription's stored Slack targets: only those may leave the URL out (null keeps it). Any other Slack
    /// target in the list is new and needs one.
    /// </param>
    private static async Task<IResult?> ValidateAsync(SaveNotificationSubscriptionRequest request,
        IValidator<SaveNotificationSubscriptionRequest> validator, IWebhookDestinationPolicyService destinations,
        IReadOnlySet<Guid> storedSlack, CancellationToken cancellationToken)
    {
        var validation = await validator.ValidateAsync(request, cancellationToken);
        if (!validation.IsValid)
            return Results.ValidationProblem(validation.ToErrorDictionary());

        // The destination policy needs the database, so it is checked here rather than in the validator.
        var policy = await destinations.GetEffectiveAsync(cancellationToken);
        var errors = new Dictionary<string, string[]>();
        var targets = request.Targets ?? [];
        for (var i = 0; i < targets.Count; i++)
        {
            switch (targets[i])
            {
                case SaveWebhookTargetRequest webhook when !destinations.CanSaveUrl(policy, webhook.Url, out var destinationError):
                    errors[$"Targets[{i}].Url"] = [destinationError!];
                    break;
                case SaveSlackTargetRequest { Url: null } slack when slack.Id is not { } known || !storedSlack.Contains(known):
                    errors[$"Targets[{i}].Url"] = [SlackUrlRequired];
                    break;
                case SaveSlackTargetRequest { Url: { } url } when !destinations.CanSaveUrl(policy, url, out _):
                    errors[$"Targets[{i}].Url"] = [SlackNotAllowed];
                    break;
            }
        }

        return errors.Count == 0 ? null : Results.ValidationProblem(errors);
    }

    private static async Task<IResult?> ValidateTargetAsync(SaveNotificationTargetRequest request, WebhookEventFamily family,
        IEnumerable<INotificationChannel> channels, IWebhookDestinationPolicyService destinations, CancellationToken cancellationToken)
    {
        var errors = SaveNotificationSubscriptionRequestValidator.ValidateTarget(request, family, channels, checkAvailability: true)
            .GroupBy(f => f.Property.Length == 0 ? "Target" : f.Property)
            .ToDictionary(g => g.Key, g => g.Select(f => f.Message).ToArray());
        if (errors.Count > 0) return Results.ValidationProblem(errors);

        if (request is SaveWebhookTargetRequest webhook)
        {
            var policy = await destinations.GetEffectiveAsync(cancellationToken);
            if (!destinations.CanSaveUrl(policy, webhook.Url, out var destinationError))
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["Url"] = [destinationError!] });
        }
        else if (request is SaveSlackTargetRequest { Url: { } url })
        {
            var policy = await destinations.GetEffectiveAsync(cancellationToken);
            if (!destinations.CanSaveUrl(policy, url, out _))
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["Url"] = [SlackNotAllowed] });
        }

        return null;
    }

    /// <summary>A stored target as the request that would save it unchanged (secrets left out: null keeps them).</summary>
    private static SaveNotificationTargetRequest AsRequest(NotificationTarget target) => target switch
    {
        WebhookTarget webhook => new SaveWebhookTargetRequest { Id = webhook.Id.Value, Url = webhook.Url, IsEnabled = webhook.IsEnabled },
        EmailTarget email => new SaveEmailTargetRequest
        {
            Id = email.Id.Value, Recipients = email.Recipients, IncludeCertificateContact = email.IncludeCertificateContact, IsEnabled = email.IsEnabled
        },
        SlackTarget slack => new SaveSlackTargetRequest { Id = slack.Id.Value, IsEnabled = slack.IsEnabled },
        _ => new SaveNotificationTargetRequest { Id = target.Id.Value, IsEnabled = target.IsEnabled }
    };
}
