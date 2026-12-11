using System.CommandLine;
using System.Net;
using Qertum.Cli.Api;
using Qertum.Cli.Auth;
using Qertum.Services;

namespace Qertum.Cli.Commands;

/// <summary>
/// <c>qca notifications targets</c>: where a subscription delivers. Each channel is its own subcommand with its own
/// options (<c>add webhook &lt;id&gt; --url</c>, <c>add email &lt;id&gt; --to</c>), so a new channel adds a subcommand
/// and changes nothing else.
/// </summary>
internal static class NotificationTargetCommands
{
    private const string ListHelp =
        "List a subscription's targets.\n\n" +
        "Read-only. One line per target: id, channel, on/off, and the webhook URL (and whether it is signed), the email recipients, or the masked Slack URL.\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 listed; 1 not signed in, no subscription with that id, or the call failed.\n" +
        "Output: --output json prints the targets as an array (never a secret or Slack URL, only hasSecret, hasUrl and maskedUrl).\n" +
        "Example: qca notifications targets list 3f2c9a1e-0000-0000-0000-000000000000";

    private const string AddWebhookHelp =
        "Add a webhook target.\n\n" +
        "Creates a target that POSTs every event of the subscription to --url. With --secret each delivery carries X-Webhook-Signature (HMAC-SHA256 of the body). The URL must be allowed by the webhook destination policy ('qca webhooks destinations').\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 added; 1 not signed in, no subscription with that id, already 10 targets, the server refused the input, or the call failed.\n" +
        "Output: the new target as key/value lines; --output json prints it as an object.\n" +
        "Example: qca notifications targets add webhook 3f2c9a1e-0000-0000-0000-000000000000 --url https://hooks.example.com/qertum --secret <secret>";

    private const string AddEmailHelp =
        "Add an email target.\n\n" +
        "Creates a target that emails every event of the subscription to the --to addresses (1 to 20, blind copies), through the SMTP server the operator configured ('qca notifications channels' says whether there is one). --include-contact (Notice family only) also mails the certificate's contact.\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 added; 1 not signed in, no subscription with that id, email not configured, already 10 targets, the server refused the input, or the call failed.\n" +
        "Output: the new target as key/value lines; --output json prints it as an object.\n" +
        "Example: qca notifications targets add email 3f2c9a1e-0000-0000-0000-000000000000 --to pki@example.com --to ops@example.com --include-contact";

    private const string AddSlackHelp =
        "Add a Slack target.\n\n" +
        "Creates a target that posts every event of the subscription to a Slack channel as a formatted message, through a Slack incoming webhook (https://hooks.slack.com/services/..., created in a Slack app under Incoming Webhooks; Workflow Builder webhooks are not supported). The URL is a credential: pass --slack-url - and pipe it in, so it stays out of shell history and process listings. It is stored encrypted and only shown masked. Under the 'Listed public' destination policy an administrator first adds a rule for https://hooks.slack.com ('qca webhooks destinations').\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 added; 1 not signed in, no subscription with that id, not an incoming-webhook URL, already 10 targets, the server refused the input, or the call failed.\n" +
        "Output: the new target as key/value lines (masked URL); --output json prints it as an object (never the URL, only hasUrl and maskedUrl).\n" +
        "Example: printf '%s' \"$SLACK_WEBHOOK_URL\" | qca notifications targets add slack 3f2c9a1e-0000-0000-0000-000000000000 --slack-url -";

    private const string UpdateSlackHelp =
        "Update a Slack target.\n\n" +
        "Changes only what you pass. Omitting --slack-url keeps the stored URL; --slack-url - reads a new one from standard input (rotation). The URL cannot be cleared: remove the target instead. --enable or --disable switches only this target (--disable wins).\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 updated; 1 not signed in, no such subscription or target, the target is not a Slack target, not an incoming-webhook URL, the server refused the input, or the call failed.\n" +
        "Output: the target as key/value lines (masked URL); --output json prints it as an object.\n" +
        "Example: printf '%s' \"$NEW_SLACK_WEBHOOK_URL\" | qca notifications targets update slack 3f2c9a1e-0000-0000-0000-000000000000 7b1d0c2e-0000-0000-0000-000000000000 --slack-url -";

    private const string UpdateWebhookHelp =
        "Update a webhook target.\n\n" +
        "Changes only what you pass. --secret \"\" clears the signing secret; omitting --secret keeps it. --enable or --disable switches only this target (--disable wins).\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 updated; 1 not signed in, no such subscription or target, the target is not a webhook, the server refused the input, or the call failed.\n" +
        "Output: the target as key/value lines; --output json prints it as an object.\n" +
        "Example: qca notifications targets update webhook 3f2c9a1e-0000-0000-0000-000000000000 7b1d0c2e-0000-0000-0000-000000000000 --url https://hooks.example.com/v2";

    private const string UpdateEmailHelp =
        "Update an email target.\n\n" +
        "Changes only what you pass. --to replaces the whole recipient list. --include-contact true|false sets the contact option (Notice family only). --enable or --disable switches only this target (--disable wins).\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 updated; 1 not signed in, no such subscription or target, the target is not an email target, the server refused the input, or the call failed.\n" +
        "Output: the target as key/value lines; --output json prints it as an object.\n" +
        "Example: qca notifications targets update email 3f2c9a1e-0000-0000-0000-000000000000 7b1d0c2e-0000-0000-0000-000000000000 --to pki@example.com --disable";

    private const string RemoveHelp =
        "Remove a target.\n\n" +
        "Deletes the target and its pending deliveries; the subscription and its other targets stay. Nothing asks for confirmation; use 'update webhook|email|slack ... --disable' to keep it.\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 removed; 1 not signed in, no such subscription or target, or the call failed.\n" +
        "Example: qca notifications targets remove 3f2c9a1e-0000-0000-0000-000000000000 7b1d0c2e-0000-0000-0000-000000000000";

    public static Command Build(Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Option<string> outputOption)
    {
        var add = new Command("add", "Add a target to a subscription: one subcommand per channel");
        add.Subcommands.Add(BuildAddWebhook(apiUrlOption, identityUrlOption, tokenOption, outputOption));
        add.Subcommands.Add(BuildAddEmail(apiUrlOption, identityUrlOption, tokenOption, outputOption));
        add.Subcommands.Add(BuildAddSlack(apiUrlOption, identityUrlOption, tokenOption, outputOption));

        var update = new Command("update", "Update a target: one subcommand per channel");
        update.Subcommands.Add(BuildUpdateWebhook(apiUrlOption, identityUrlOption, tokenOption, outputOption));
        update.Subcommands.Add(BuildUpdateEmail(apiUrlOption, identityUrlOption, tokenOption, outputOption));
        update.Subcommands.Add(BuildUpdateSlack(apiUrlOption, identityUrlOption, tokenOption, outputOption));

        var cmd = new Command("targets", "Manage where a subscription delivers: webhook, email and Slack targets");
        cmd.Subcommands.Add(BuildList(apiUrlOption, identityUrlOption, tokenOption, outputOption));
        cmd.Subcommands.Add(add);
        cmd.Subcommands.Add(update);
        cmd.Subcommands.Add(BuildRemove(apiUrlOption, identityUrlOption, tokenOption));
        return cmd;
    }

    private static Argument<Guid> TargetIdArgument() =>
        new("target-id") { Description = "Target ID (a GUID, as printed by 'qca notifications targets list')" };

    private static Command BuildList(Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Option<string> outputOption)
    {
        var idArg = NotificationCommands.IdArgument();
        var cmd = new Command("list", ListHelp);
        cmd.Arguments.Add(idArg);

        cmd.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;

            var id = new NotificationSubscriptionId(result.GetValue(idArg));
            return await CliApi.RunAsync(async () =>
            {
                var subscription = await CliApi.CreateClient(session).GetNotificationSubscriptionAsync(id, ct);
                if (subscription is null) return await NotificationCommands.NotFoundAsync(id);
                if (result.GetValue(outputOption) == "json") return CliApi.PrintJson(subscription.Targets);
                if (subscription.Targets.Count == 0)
                {
                    Console.WriteLine($"No targets. Add one: qca notifications targets add webhook|email|slack {id} ...");
                    return 0;
                }

                foreach (var target in subscription.Targets)
                    PrintTarget(target);
                return 0;
            });
        });

        return cmd;
    }

    private static Command BuildAddWebhook(Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Option<string> outputOption)
    {
        var idArg = NotificationCommands.IdArgument();
        var urlOpt = new Option<string>("--url") { Description = "Absolute http or https URL that receives the POST, up to 2000 characters; {field} placeholders of the family allowed after the host. Required", Required = true };
        urlOpt.Aliases.Add("-u");
        var secretOpt = new Option<string?>("--secret") { Description = "Signing secret: deliveries carry X-Webhook-Signature (HMAC-SHA256 of the body). Default: none" };
        var disabledFlag = new Option<bool>("--disabled") { Description = "Add the target switched off. Default: off (added enabled)" };
        var cmd = new Command("webhook", AddWebhookHelp);
        cmd.Arguments.Add(idArg);
        cmd.Options.Add(urlOpt);
        cmd.Options.Add(secretOpt);
        cmd.Options.Add(disabledFlag);

        cmd.SetAction(async (result, ct) =>
        {
            var request = new SaveWebhookTargetRequest
            {
                Url = result.GetValue(urlOpt)!,
                Secret = result.GetValue(secretOpt) is { Length: > 0 } secret ? secret : null,
                IsEnabled = !result.GetValue(disabledFlag)
            };
            return await AddAsync(result, new NotificationSubscriptionId(result.GetValue(idArg)), request,
                apiUrlOption, identityUrlOption, tokenOption, outputOption, ct);
        });

        return cmd;
    }

    private static Command BuildAddEmail(Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Option<string> outputOption)
    {
        var idArg = NotificationCommands.IdArgument();
        var toOpt = new Option<string[]>("--to") { Description = "Recipient address (plain, no display name); repeat for up to 20. Required", Required = true, AllowMultipleArgumentsPerToken = true };
        var contactFlag = new Option<bool>("--include-contact") { Description = "Notice family only: also email the certificate's contact. Default: off" };
        var disabledFlag = new Option<bool>("--disabled") { Description = "Add the target switched off. Default: off (added enabled)" };
        var cmd = new Command("email", AddEmailHelp);
        cmd.Arguments.Add(idArg);
        cmd.Options.Add(toOpt);
        cmd.Options.Add(contactFlag);
        cmd.Options.Add(disabledFlag);

        cmd.SetAction(async (result, ct) =>
        {
            var request = new SaveEmailTargetRequest
            {
                Recipients = [.. result.GetValue(toOpt) ?? []],
                IncludeCertificateContact = result.GetValue(contactFlag),
                IsEnabled = !result.GetValue(disabledFlag)
            };
            return await AddAsync(result, new NotificationSubscriptionId(result.GetValue(idArg)), request,
                apiUrlOption, identityUrlOption, tokenOption, outputOption, ct);
        });

        return cmd;
    }

    private static Option<string?> SlackUrlOption(bool required) =>
        new("--slack-url")
        {
            Description = required
                ? "The Slack incoming-webhook URL, or '-' to read it from standard input (recommended: keeps it out of shell history). Required"
                : "A new incoming-webhook URL, or '-' to read it from standard input. Default: keep",
            Required = required
        };

    private static Command BuildAddSlack(Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Option<string> outputOption)
    {
        var idArg = NotificationCommands.IdArgument();
        var urlOpt = SlackUrlOption(required: true);
        var disabledFlag = new Option<bool>("--disabled") { Description = "Add the target switched off. Default: off (added enabled)" };
        var cmd = new Command("slack", AddSlackHelp);
        cmd.Arguments.Add(idArg);
        cmd.Options.Add(urlOpt);
        cmd.Options.Add(disabledFlag);

        cmd.SetAction(async (result, ct) =>
        {
            var (url, error) = await ReadSlackUrlAsync(result.GetValue(urlOpt)!, Console.In, ct);
            if (error is not null)
            {
                await Console.Error.WriteLineAsync($"error: {error}");
                return 1;
            }

            var request = new SaveSlackTargetRequest { Url = url, IsEnabled = !result.GetValue(disabledFlag) };
            return await AddAsync(result, new NotificationSubscriptionId(result.GetValue(idArg)), request,
                apiUrlOption, identityUrlOption, tokenOption, outputOption, ct);
        });

        return cmd;
    }

    private static Command BuildUpdateSlack(Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Option<string> outputOption)
    {
        var idArg = NotificationCommands.IdArgument();
        var targetArg = TargetIdArgument();
        var urlOpt = SlackUrlOption(required: false);
        var (enableFlag, disableFlag) = EnableOptions();
        var cmd = new Command("slack", UpdateSlackHelp);
        cmd.Arguments.Add(idArg);
        cmd.Arguments.Add(targetArg);
        foreach (var option in new Option[] { urlOpt, enableFlag, disableFlag })
            cmd.Options.Add(option);

        cmd.SetAction(async (result, ct) =>
        {
            string? url = null;
            if (result.GetValue(urlOpt) is { } given)
            {
                (url, var error) = await ReadSlackUrlAsync(given, Console.In, ct);
                if (error is not null)
                {
                    await Console.Error.WriteLineAsync($"error: {error}");
                    return 1;
                }
            }

            return await UpdateAsync(result, idArg, targetArg, NotificationChannelKind.Slack,
                existing => BuildSlackUpdate((SlackTarget)existing, url, Enabled(result, enableFlag, disableFlag)),
                apiUrlOption, identityUrlOption, tokenOption, outputOption, ct);
        });

        return cmd;
    }

    /// <summary>
    /// The Slack URL from <c>--slack-url</c>: <c>-</c> reads one line from <paramref name="stdin"/>. Checked here with
    /// the server's rule and messages, so a mistyped URL fails before sign-in; the error never echoes the URL.
    /// </summary>
    internal static async Task<(string? Url, string? Error)> ReadSlackUrlAsync(string value, TextReader stdin, CancellationToken ct)
    {
        var url = (value == "-" ? await stdin.ReadLineAsync(ct) : value)?.Trim();
        if (string.IsNullOrEmpty(url))
            return (null, SlackWebhookUrl.RefusedMessage);
        if (SlackWebhookUrl.IsWorkflowTrigger(url))
            return (null, SlackWebhookUrl.WorkflowTriggerMessage);
        return SlackWebhookUrl.TryParse(url, out _, out _) ? (url, null) : (null, SlackWebhookUrl.RefusedMessage);
    }

    /// <summary>The Slack update: a null URL keeps the stored one (it cannot be cleared).</summary>
    internal static SaveSlackTargetRequest BuildSlackUpdate(SlackTarget existing, string? url, bool? enabled) => new()
    {
        Id = existing.Id.Value,
        Url = url,
        IsEnabled = enabled ?? existing.IsEnabled
    };

    private static async Task<int> AddAsync(ParseResult result, NotificationSubscriptionId id, SaveNotificationTargetRequest request,
        Option<string?> apiUrlOption, Option<string?> identityUrlOption, Option<string?> tokenOption, Option<string> outputOption,
        CancellationToken ct)
    {
        var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
        if (session is null) return 1;

        return await CliApi.RunAsync(async () =>
        {
            NotificationTarget added;
            try
            {
                added = await CliApi.CreateClient(session).AddNotificationTargetAsync(id, request, ct);
            }
            catch (ApiProblemException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
            {
                return await NotificationCommands.NotFoundAsync(id);
            }

            if (result.GetValue(outputOption) == "json") return CliApi.PrintJson(added);
            PrintTarget(added);
            return 0;
        });
    }

    private static Command BuildUpdateWebhook(Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Option<string> outputOption)
    {
        var idArg = NotificationCommands.IdArgument();
        var targetArg = TargetIdArgument();
        var urlOpt = new Option<string?>("--url") { Description = "New URL (absolute http or https). Default: keep" };
        urlOpt.Aliases.Add("-u");
        var secretOpt = new Option<string?>("--secret") { Description = "New signing secret; an empty string (--secret \"\") clears it. Default: keep" };
        var (enableFlag, disableFlag) = EnableOptions();
        var cmd = new Command("webhook", UpdateWebhookHelp);
        cmd.Arguments.Add(idArg);
        cmd.Arguments.Add(targetArg);
        foreach (var option in new Option[] { urlOpt, secretOpt, enableFlag, disableFlag })
            cmd.Options.Add(option);

        cmd.SetAction(async (result, ct) => await UpdateAsync(result, idArg, targetArg, NotificationChannelKind.Webhook,
            existing => BuildWebhookUpdate((WebhookTarget)existing, result.GetValue(urlOpt), result.GetValue(secretOpt),
                Enabled(result, enableFlag, disableFlag)),
            apiUrlOption, identityUrlOption, tokenOption, outputOption, ct));

        return cmd;
    }

    private static Command BuildUpdateEmail(Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Option<string> outputOption)
    {
        var idArg = NotificationCommands.IdArgument();
        var targetArg = TargetIdArgument();
        var toOpt = new Option<string[]>("--to") { Description = "Replace the recipient list with these addresses; repeat for several. Default: keep", AllowMultipleArgumentsPerToken = true };
        var contactOpt = new Option<string?>("--include-contact") { Description = "Also email the certificate's contact (Notice family only). Choices: true, false. Default: keep" };
        contactOpt.AcceptOnlyFromAmong("true", "false");
        var (enableFlag, disableFlag) = EnableOptions();
        var cmd = new Command("email", UpdateEmailHelp);
        cmd.Arguments.Add(idArg);
        cmd.Arguments.Add(targetArg);
        foreach (var option in new Option[] { toOpt, contactOpt, enableFlag, disableFlag })
            cmd.Options.Add(option);

        cmd.SetAction(async (result, ct) => await UpdateAsync(result, idArg, targetArg, NotificationChannelKind.Email,
            existing => BuildEmailUpdate((EmailTarget)existing, result.GetValue(toOpt),
                result.GetValue(contactOpt) is { } c ? c == "true" : null, Enabled(result, enableFlag, disableFlag)),
            apiUrlOption, identityUrlOption, tokenOption, outputOption, ct));

        return cmd;
    }

    private static async Task<int> UpdateAsync(ParseResult result, Argument<Guid> idArg, Argument<Guid> targetArg,
        NotificationChannelKind channel, Func<NotificationTarget, SaveNotificationTargetRequest> build,
        Option<string?> apiUrlOption, Option<string?> identityUrlOption, Option<string?> tokenOption, Option<string> outputOption,
        CancellationToken ct)
    {
        var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
        if (session is null) return 1;

        var id = new NotificationSubscriptionId(result.GetValue(idArg));
        var targetId = new NotificationTargetId(result.GetValue(targetArg));
        return await CliApi.RunAsync(async () =>
        {
            var client = CliApi.CreateClient(session);
            // Fetched to merge: every option left out keeps the target's current value.
            var subscription = await client.GetNotificationSubscriptionAsync(id, ct);
            var existing = subscription?.Targets.FirstOrDefault(t => t.Id == targetId);
            if (existing is null)
            {
                await Console.Error.WriteLineAsync($"error: target {targetId} of subscription {id} not found");
                return 1;
            }

            if (existing.Channel != channel)
            {
                await Console.Error.WriteLineAsync(
                    $"error: target {targetId} is a {existing.Channel.ToString().ToLowerInvariant()} target; use 'targets update {existing.Channel.ToString().ToLowerInvariant()} {id} {targetId}'");
                return 1;
            }

            var updated = await client.UpdateNotificationTargetAsync(id, targetId, build(existing), ct);
            if (result.GetValue(outputOption) == "json") return CliApi.PrintJson(updated);
            PrintTarget(updated);
            return 0;
        });
    }

    private static Command BuildRemove(Option<string?> apiUrlOption, Option<string?> identityUrlOption, Option<string?> tokenOption)
    {
        var idArg = NotificationCommands.IdArgument();
        var targetArg = TargetIdArgument();
        var cmd = new Command("remove", RemoveHelp);
        cmd.Arguments.Add(idArg);
        cmd.Arguments.Add(targetArg);

        cmd.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;

            var id = new NotificationSubscriptionId(result.GetValue(idArg));
            var targetId = new NotificationTargetId(result.GetValue(targetArg));
            return await CliApi.RunAsync(async () =>
            {
                try
                {
                    await CliApi.CreateClient(session).RemoveNotificationTargetAsync(id, targetId, ct);
                }
                catch (ApiProblemException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
                {
                    await Console.Error.WriteLineAsync($"error: target {targetId} of subscription {id} not found");
                    return 1;
                }

                Console.WriteLine($"removed  {targetId}");
                return 0;
            });
        });

        return cmd;
    }

    private static (Option<bool> Enable, Option<bool> Disable) EnableOptions() =>
        (new Option<bool>("--enable") { Description = "Switch this target on. Default: off (unchanged)" },
         new Option<bool>("--disable") { Description = "Switch this target off. Default: off (unchanged); wins over --enable" });

    private static bool? Enabled(ParseResult result, Option<bool> enable, Option<bool> disable) =>
        result.GetValue(disable) ? false : result.GetValue(enable) ? true : null;

    /// <summary>The webhook update: omitted values keep the target's; a null secret keeps the stored one, "" clears it.</summary>
    internal static SaveWebhookTargetRequest BuildWebhookUpdate(WebhookTarget existing, string? url, string? secret, bool? enabled) => new()
    {
        Id = existing.Id.Value,
        Url = url ?? existing.Url,
        Secret = secret,
        IsEnabled = enabled ?? existing.IsEnabled
    };

    /// <summary>The email update: omitted values keep the target's; <paramref name="to"/> replaces the recipient list.</summary>
    internal static SaveEmailTargetRequest BuildEmailUpdate(EmailTarget existing, string[]? to, bool? includeContact, bool? enabled) => new()
    {
        Id = existing.Id.Value,
        Recipients = to is { Length: > 0 } ? [.. to] : [.. existing.Recipients],
        IncludeCertificateContact = includeContact ?? existing.IncludeCertificateContact,
        IsEnabled = enabled ?? existing.IsEnabled
    };

    private static void PrintTarget(NotificationTarget t) => Console.WriteLine(DescribeTarget(t));

    /// <summary>One target line: id, channel, on/off and what it delivers to (the Slack URL only masked).</summary>
    internal static string DescribeTarget(NotificationTarget t)
    {
        var state = t.IsEnabled ? "on " : "off";
        return t switch
        {
            WebhookTarget w => $"{t.Id}  webhook  {state}  {CliApi.Trunc(w.Url, 200)}{(w.HasSecret ? "  (signed)" : "")}",
            EmailTarget e => $"{t.Id}  email    {state}  {CliApi.Trunc(string.Join(", ", e.Recipients), 400)}" +
                             (e.IncludeCertificateContact ? "  (+ certificate contact)" : ""),
            SlackTarget s => $"{t.Id}  slack    {state}  {s.MaskedUrl ?? "(no URL)"}",
            _ => $"{t.Id}  {t.Channel.ToString().ToLowerInvariant()}  {state}"
        };
    }
}
