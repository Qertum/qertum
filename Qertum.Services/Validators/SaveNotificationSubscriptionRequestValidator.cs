using System.Net.Mail;
using FluentValidation;
using Qertum.Services.Webhooks;

namespace Qertum.Services.Validators;

/// <summary>
/// Validates a subscription and every target: the family and event rules of 1.0 webhooks, the webhook URL rules per
/// webhook target, recipients per email target, and that each target's channel is available on this server.
/// The destination policy check of webhook URLs is the endpoint's (it needs the database).
/// </summary>
internal sealed class SaveNotificationSubscriptionRequestValidator : AbstractValidator<SaveNotificationSubscriptionRequest>
{
    internal const int MaxTargets = 10;
    internal const int MaxRecipients = 20;

    public SaveNotificationSubscriptionRequestValidator(IEnumerable<INotificationChannel> channels)
    {
        var byKind = channels.ToDictionary(c => c.Kind);

        RuleFor(r => r.Name).NotEmpty().MaximumLength(200);
        RuleFor(r => r.Family).IsInEnum();

        RuleFor(r => r.EventsJson)
            .NotEmpty()
            .Must((request, json) => SaveWebhookRequestValidator.BeEventsOfFamily(json, request.Family))
            .WithMessage((request, json) => SaveWebhookRequestValidator.EventsMessage(json, request.Family))
            .When(r => Enum.IsDefined(r.Family));

        RuleFor(r => r.Targets)
            .Must(targets => targets is null || targets.Count <= MaxTargets)
            .WithMessage($"A subscription has at most {MaxTargets} targets.");

        // Two entries naming one target would both be applied to it, the last silently winning.
        RuleFor(r => r.Targets)
            .Must(targets => targets is null ||
                             targets.Where(t => t?.Id is not null).GroupBy(t => t!.Id).All(g => g.Count() == 1))
            .WithMessage("Each target id may appear only once.");

        // Failure names are relative: FluentValidation prefixes the element path ("Targets[0].Url").
        RuleForEach(r => r.Targets).Custom((target, context) =>
        {
            foreach (var (property, message) in ValidateTarget(target, context.InstanceToValidate.Family, byKind.Values, checkAvailability: true))
                context.AddFailure(property, message);
        }).When(r => r.Targets is not null);
    }

    /// <summary>
    /// The rules for one target of a subscription in <paramref name="family"/>, as (relative property, message); empty
    /// when it is valid. Used for each target of a subscription and for the single-target routes.
    /// <paramref name="checkAvailability"/> refuses an enabled target on a channel this server cannot use; a stored target
    /// re-checked after a family change skips it, so the subscription stays editable after the operator removes SMTP.
    /// </summary>
    internal static IEnumerable<(string Property, string Message)> ValidateTarget(SaveNotificationTargetRequest? target,
        WebhookEventFamily family, IEnumerable<INotificationChannel> channels, bool checkAvailability)
    {
        if (target is null)
        {
            yield return (string.Empty, "A target is required.");
            yield break;
        }

        if (target.Channel is not { } kind)
        {
            yield return (string.Empty, "Each target needs a \"channel\": Webhook, Email or Slack.");
            yield break;
        }

        // An unavailable channel refuses enabled targets only: a disabled one never sends.
        var status = channels.FirstOrDefault(c => c.Kind == kind)?.GetStatus();
        if (status is null || (checkAvailability && !status.Available && target.IsEnabled))
        {
            yield return (string.Empty, status?.Reason ?? $"The {kind} channel is not available on this server.");
            yield break;
        }

        switch (target)
        {
            case SaveWebhookTargetRequest webhook:
                if (string.IsNullOrEmpty(webhook.Url) || webhook.Url.Length > 2000 ||
                    !WebhookDestinationTarget.TryParse(webhook.Url, out _, out _))
                    yield return ("Url", SaveWebhookRequestValidator.UrlMessage);
                // Placeholders are checked against the chosen family, so switching a subscription's family
                // re-validates its URLs instead of silently emitting blanks.
                else if (Enum.IsDefined(family) && !WebhookUrlTemplate.TryValidate(webhook.Url, family, out var error))
                    yield return ("Url", error ?? "Url contains an unsupported placeholder.");
                break;

            case SaveEmailTargetRequest email:
                if (email.Recipients is not { Count: >= 1 and <= MaxRecipients })
                {
                    yield return ("Recipients", $"An email target needs 1 to {MaxRecipients} recipients.");
                }
                else
                {
                    for (var i = 0; i < email.Recipients.Count; i++)
                    {
                        if (!IsPlainAddress(email.Recipients[i]))
                            yield return ($"Recipients[{i}]", "Each recipient must be a plain email address, without a display name.");
                    }

                    if (email.Recipients.Distinct(StringComparer.OrdinalIgnoreCase).Count() != email.Recipients.Count)
                        yield return ("Recipients", "Each recipient may appear only once.");
                }

                // contactEmail travels only in the Notice family; anywhere else it would be personal data where it
                // does not belong (and the family carries no contact to add).
                if (email.IncludeCertificateContact && family != WebhookEventFamily.Notice)
                    yield return ("IncludeCertificateContact", "Only the Notice family carries the certificate's contact.");
                break;

            case SaveSlackTargetRequest slack:
                // null keeps the stored URL, which only an existing target has; the URL cannot be cleared.
                if (slack.Url is null)
                {
                    if (slack.Id is null)
                        yield return ("Url", SlackWebhookUrl.MissingMessage);
                }
                else if (SlackWebhookUrl.IsWorkflowTrigger(slack.Url))
                    yield return ("Url", SlackWebhookUrl.WorkflowTriggerMessage);
                else if (!SlackWebhookUrl.TryParse(slack.Url, out _, out _))
                    yield return ("Url", SlackWebhookUrl.RefusedMessage);
                break;
        }
    }

    /// <summary>A bare address that parses and round-trips unchanged: no display name, no header injection.</summary>
    internal static bool IsPlainAddress(string? value) =>
        !string.IsNullOrEmpty(value) && value.Length <= 254 && !value.Any(char.IsControl) &&
        MailAddress.TryCreate(value, out var address) && address.DisplayName.Length == 0 &&
        string.Equals(address.Address, value, StringComparison.Ordinal);
}
