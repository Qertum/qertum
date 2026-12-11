using System.CommandLine;
using System.Net;
using System.Text.Json;
using Qertum.Cli.Api;
using Qertum.Cli.Auth;
using Qertum.Services;

namespace Qertum.Cli.Commands;

/// <summary>
/// <c>qca notifications</c>: subscriptions that pick an event family once and deliver it to one or more targets, each
/// on its own channel (webhook, email, Slack), plus test sends, delivery history and channel availability.
/// </summary>
internal static class NotificationCommands
{
    // The server's own catalog (Qertum.Contracts), so a new event or family reaches the CLI with no edit.
    private static readonly string[] Families = Enum.GetNames<WebhookEventFamily>();

    private static readonly string[] AllEvents = [.. WellKnownWebhookEvents.All.Order(StringComparer.Ordinal)];

    private static readonly string[] Channels = ["webhook", "email", "slack"];

    private static readonly string EventsByFamily = string.Join("; ",
        Enum.GetValues<WebhookEventFamily>().Select(f =>
            $"{f}: {string.Join(", ", WellKnownWebhookEvents.EventsFor(f).Order(StringComparer.Ordinal))}"));

    private const string ListHelp =
        "List notification subscriptions.\n\n" +
        "Read-only. One line per subscription: id, name, family, events ('all' means the whole family), whether it is enabled, and its targets (webhook URL host, number of email recipients, slack). Never prints a secret or an email address; use 'get' for the addresses.\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 listed (also when there are none); 1 not signed in, or the call failed (403 means you lack settings.edit).\n" +
        "Output: --output json prints the subscriptions with their targets as an array (never a secret, only hasSecret).\n" +
        "Example: qca notifications subscriptions list --channel email";

    private const string GetHelp =
        "Show one notification subscription with every target.\n\n" +
        "Read-only. Prints the subscription and, per target, its id, channel, whether it is enabled, and the webhook URL (and whether a secret is set), the email recipients, or the masked Slack URL.\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 shown; 1 not signed in, no subscription with that id, or the call failed.\n" +
        "Output: --output json prints the subscription object.\n" +
        "Example: qca notifications subscriptions get 3f2c9a1e-0000-0000-0000-000000000000";

    private const string CreateHelp =
        "Create a notification subscription.\n\n" +
        "Creates a subscription to one event family (or -e events within it). It delivers nothing until you add targets: 'qca notifications targets add webhook|email|slack <id>'. A subscription has at most 10 targets.\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 created; 1 not signed in, an event outside the family, the server refused the input, or the call failed.\n" +
        "Output: the new subscription as key/value lines; --output json prints it as an object.\n" +
        "Example: qca notifications subscriptions create -n expiry -F Notice -e CertificateExpiring";

    private const string UpdateHelp =
        "Update a notification subscription's name, family, events or enabled state.\n\n" +
        "Changes only what you pass; its targets stay as they are (manage them with 'qca notifications targets'). -e replaces the event list. A new --family is refused when a target does not fit it (a placeholder the family does not carry, or the certificate contact outside Notice). --enable or --disable sets the whole subscription (--disable wins).\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 updated; 1 not signed in, no subscription with that id, an event outside the family, the server refused the input, or the call failed.\n" +
        "Output: the updated subscription as key/value lines; --output json prints it as an object.\n" +
        "Example: qca notifications subscriptions update 3f2c9a1e-0000-0000-0000-000000000000 -e CertificateExpiring -e RenewalFailed --disable";

    private const string DeleteHelp =
        "Delete a notification subscription.\n\n" +
        "Deletes the subscription, its targets and their pending deliveries. Nothing asks for confirmation; use 'update --disable' to keep it.\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 deleted; 1 not signed in, no subscription with that id, or the call failed.\n" +
        "Example: qca notifications subscriptions delete 3f2c9a1e-0000-0000-0000-000000000000";

    private const string TestHelp =
        "Send a test notification.\n\n" +
        "Creates one test delivery per enabled target: a sample event of the subscription's family, marked 'Test notification', to its enabled targets (or only --target), whatever the event subset. Delivery happens in the background; 'qca notifications deliveries' shows the result. Audited.\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 queued (also 0 rows for a disabled subscription); 1 not signed in, no such subscription or target, or the call failed.\n" +
        "Output: the number of deliveries queued; --output json prints {\"queued\": n}.\n" +
        "Example: qca notifications subscriptions test 3f2c9a1e-0000-0000-0000-000000000000";

    private const string DeliveriesHelp =
        "Show notification delivery history.\n\n" +
        "Read-only. Newest first: time, channel, event, status, attempts and the last error. Never the payload, URL or recipients.\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 listed; 1 not signed in, or the call failed.\n" +
        "Output: --output json prints the deliveries as an array.\n" +
        "Example: qca notifications deliveries --channel email --take 20";

    private const string ChannelsHelp =
        "Show which notification channels this server can use.\n\n" +
        "Read-only. Email is available only when the operator configured an SMTP host (Notifications__Email__Smtp__Host); a warning shows when SMTP is not encrypted.\n" +
        "Needs: settings.edit.\n" +
        "Exit codes: 0 shown; 1 not signed in, or the call failed.\n" +
        "Output: --output json prints the channel statuses as an array.\n" +
        "Example: qca notifications channels";

    public static Command Build(
        Option<string?> apiUrlOption,
        Option<string?> identityUrlOption,
        Option<string?> tokenOption,
        Option<string> outputOption)
    {
        var subscriptions = new Command("subscriptions", "Manage notification subscriptions and their targets");
        subscriptions.Subcommands.Add(BuildList(apiUrlOption, identityUrlOption, tokenOption, outputOption));
        subscriptions.Subcommands.Add(BuildGet(apiUrlOption, identityUrlOption, tokenOption, outputOption));
        subscriptions.Subcommands.Add(BuildCreate(apiUrlOption, identityUrlOption, tokenOption, outputOption));
        subscriptions.Subcommands.Add(BuildUpdate(apiUrlOption, identityUrlOption, tokenOption, outputOption));
        subscriptions.Subcommands.Add(BuildDelete(apiUrlOption, identityUrlOption, tokenOption));
        subscriptions.Subcommands.Add(BuildTest(apiUrlOption, identityUrlOption, tokenOption, outputOption));

        var cmd = new Command("notifications", "Notification subscriptions, their webhook, email and Slack targets, deliveries and channels");
        cmd.Subcommands.Add(subscriptions);
        cmd.Subcommands.Add(NotificationTargetCommands.Build(apiUrlOption, identityUrlOption, tokenOption, outputOption));
        cmd.Subcommands.Add(BuildDeliveries(apiUrlOption, identityUrlOption, tokenOption, outputOption));
        cmd.Subcommands.Add(BuildChannels(apiUrlOption, identityUrlOption, tokenOption, outputOption));
        return cmd;
    }

    internal static NotificationChannelKind? ParseChannel(string? value) => value switch
    {
        "webhook" => NotificationChannelKind.Webhook,
        "email" => NotificationChannelKind.Email,
        "slack" => NotificationChannelKind.Slack,
        _ => null
    };

    private static Option<string?> ChannelOption(string description)
    {
        var option = new Option<string?>("--channel") { Description = $"{description} Choices: webhook, email, slack. Default: all channels" };
        option.AcceptOnlyFromAmong(Channels);
        return option;
    }

    internal static Argument<Guid> IdArgument() =>
        new("id") { Description = "Subscription ID (a GUID, as printed by 'qca notifications subscriptions list')" };

    private static Command BuildList(Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Option<string> outputOption)
    {
        var channelOpt = ChannelOption("Only subscriptions with a target on this channel.");
        var cmd = new Command("list", ListHelp);
        cmd.Options.Add(channelOpt);

        cmd.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;

            return await CliApi.RunAsync(async () =>
            {
                var subscriptions = await CliApi.CreateClient(session)
                    .GetNotificationSubscriptionsAsync(ParseChannel(result.GetValue(channelOpt)), ct);
                if (result.GetValue(outputOption) == "json") return CliApi.PrintJson(subscriptions);

                if (subscriptions.Count == 0) { Console.WriteLine("No notification subscriptions."); return 0; }

                Console.WriteLine($"{"ID",-36}  {"Name",-20}  {"Family",-18}  {"Events",-20}  {"Enabled",-7}  Targets");
                Console.WriteLine(new string('-', 140));
                foreach (var s in subscriptions)
                    Console.WriteLine($"{s.Id,-36}  {CliApi.Trunc(s.Name, 20),-20}  {CliApi.Trunc(s.Family.ToString(), 18),-18}  " +
                                      $"{CliApi.Trunc(FormatEvents(s.EventsJson), 20),-20}  {(s.IsEnabled ? "yes" : "no"),-7}  " +
                                      CliApi.Trunc(DescribeTargets(s), 60));
                return 0;
            });
        });

        return cmd;
    }

    private static Command BuildGet(Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Option<string> outputOption)
    {
        var idArg = IdArgument();
        var cmd = new Command("get", GetHelp);
        cmd.Arguments.Add(idArg);

        cmd.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;

            var id = new NotificationSubscriptionId(result.GetValue(idArg));
            return await CliApi.RunAsync(async () =>
            {
                var subscription = await CliApi.CreateClient(session).GetNotificationSubscriptionAsync(id, ct);
                if (subscription is null) return await NotFoundAsync(id);
                if (result.GetValue(outputOption) == "json") return CliApi.PrintJson(subscription);
                Print(subscription);
                return 0;
            });
        });

        return cmd;
    }

    private static Command BuildCreate(Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Option<string> outputOption)
    {
        var nameOpt = new Option<string>("--name") { Description = "Display name, up to 200 characters. Required", Required = true };
        nameOpt.Aliases.Add("-n");
        var familyOpt = FamilyOption("Event family the subscription receives.", "CertificateRequest");
        familyOpt.DefaultValueFactory = _ => nameof(WebhookEventFamily.CertificateRequest);
        var eventOpt = EventOption("Event within --family to deliver; repeat for several. Default: the whole family, including events added later.");
        var disabledFlag = new Option<bool>("--disabled") { Description = "Create the subscription disabled. Default: off (created enabled)" };

        var cmd = new Command("create", CreateHelp);
        foreach (var option in new Option[] { nameOpt, familyOpt, eventOpt, disabledFlag })
            cmd.Options.Add(option);

        cmd.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;

            var family = Enum.Parse<WebhookEventFamily>(result.GetValue(familyOpt)!);
            var events = result.GetValue(eventOpt) ?? [];
            if (await RefuseStrayEventsAsync(events, family)) return 1;

            return await CliApi.RunAsync(async () =>
            {
                var created = await CliApi.CreateClient(session).CreateNotificationSubscriptionAsync(new SaveNotificationSubscriptionRequest
                {
                    Name = result.GetValue(nameOpt)!,
                    Family = family,
                    // An empty array means the whole family, so a family that later gains an event needs no edit.
                    EventsJson = JsonSerializer.Serialize(events, CliJsonContext.Default.StringArray),
                    IsEnabled = !result.GetValue(disabledFlag)
                }, ct);
                if (result.GetValue(outputOption) == "json") return CliApi.PrintJson(created);
                Print(created);
                Console.WriteLine($"next     qca notifications targets add webhook|email|slack {created.Id} ...");
                return 0;
            });
        });

        return cmd;
    }

    private static Command BuildUpdate(Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Option<string> outputOption)
    {
        var idArg = IdArgument();
        var nameOpt = new Option<string?>("--name") { Description = "New display name. Default: keep" };
        nameOpt.Aliases.Add("-n");
        var familyOpt = FamilyOption("New event family.", "keep the current one");
        var eventOpt = EventOption("Replace the event list with these; repeat for several. Default: keep the current events.");
        var enableFlag = new Option<bool>("--enable") { Description = "Enable the subscription. Default: off (unchanged)" };
        var disableFlag = new Option<bool>("--disable") { Description = "Disable the subscription. Default: off (unchanged); wins over --enable" };

        var cmd = new Command("update", UpdateHelp);
        cmd.Arguments.Add(idArg);
        foreach (var option in new Option[] { nameOpt, familyOpt, eventOpt, enableFlag, disableFlag })
            cmd.Options.Add(option);

        cmd.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;

            var id = new NotificationSubscriptionId(result.GetValue(idArg));
            return await CliApi.RunAsync(async () =>
            {
                var client = CliApi.CreateClient(session);
                var existing = await client.GetNotificationSubscriptionAsync(id, ct);
                if (existing is null) return await NotFoundAsync(id);

                var family = result.GetValue(familyOpt) is { } f ? Enum.Parse<WebhookEventFamily>(f) : existing.Family;
                var events = result.GetValue(eventOpt);
                if (await RefuseStrayEventsAsync(events ?? [], family)) return 1;
                bool? enabled = result.GetValue(disableFlag) ? false : result.GetValue(enableFlag) ? true : null;

                var updated = await client.UpdateNotificationSubscriptionAsync(id,
                    BuildFieldsUpdate(existing, result.GetValue(nameOpt), family, events, enabled), ct);
                if (result.GetValue(outputOption) == "json") return CliApi.PrintJson(updated);
                Print(updated);
                return 0;
            });
        });

        return cmd;
    }

    private static Command BuildDelete(Option<string?> apiUrlOption, Option<string?> identityUrlOption, Option<string?> tokenOption)
    {
        var idArg = IdArgument();
        var cmd = new Command("delete", DeleteHelp);
        cmd.Arguments.Add(idArg);

        cmd.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;

            var id = new NotificationSubscriptionId(result.GetValue(idArg));
            return await CliApi.RunAsync(async () =>
            {
                try
                {
                    await CliApi.CreateClient(session).DeleteNotificationSubscriptionAsync(id, ct);
                }
                catch (ApiProblemException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
                {
                    return await NotFoundAsync(id);
                }

                Console.WriteLine($"deleted  {id}");
                return 0;
            });
        });

        return cmd;
    }

    private static Command BuildTest(Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Option<string> outputOption)
    {
        var idArg = IdArgument();
        var targetOpt = new Option<Guid?>("--target") { Description = "Only this target (its id, see 'get'). Default: every enabled target" };
        var cmd = new Command("test", TestHelp);
        cmd.Arguments.Add(idArg);
        cmd.Options.Add(targetOpt);

        cmd.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;

            var id = new NotificationSubscriptionId(result.GetValue(idArg));
            return await CliApi.RunAsync(async () =>
            {
                int queued;
                try
                {
                    queued = await CliApi.CreateClient(session).SendNotificationTestAsync(id,
                        result.GetValue(targetOpt) is { } target ? new NotificationTargetId(target) : null, ct);
                }
                catch (ApiProblemException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
                {
                    await Console.Error.WriteLineAsync($"error: subscription {id} or that target was not found");
                    return 1;
                }

                if (result.GetValue(outputOption) == "json") return CliApi.PrintJson(new SendNotificationTestResponse(queued));
                Console.WriteLine($"queued  {queued} test deliver{(queued == 1 ? "y" : "ies")}");
                return 0;
            });
        });

        return cmd;
    }

    private static Command BuildDeliveries(Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Option<string> outputOption)
    {
        var subscriptionOpt = new Option<Guid?>("--subscription") { Description = "Only this subscription's deliveries. Default: all" };
        var channelOpt = ChannelOption("Only deliveries on this channel.");
        var takeOpt = new Option<int>("--take") { Description = "How many, 1 to 200. Default: 50", DefaultValueFactory = _ => 50 };
        var cmd = new Command("deliveries", DeliveriesHelp);
        cmd.Options.Add(subscriptionOpt);
        cmd.Options.Add(channelOpt);
        cmd.Options.Add(takeOpt);

        cmd.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;

            return await CliApi.RunAsync(async () =>
            {
                var deliveries = await CliApi.CreateClient(session).GetNotificationDeliveriesAsync(
                    result.GetValue(subscriptionOpt) is { } s ? new NotificationSubscriptionId(s) : null,
                    ParseChannel(result.GetValue(channelOpt)), 0, Math.Clamp(result.GetValue(takeOpt), 1, 200), ct);
                if (result.GetValue(outputOption) == "json") return CliApi.PrintJson(deliveries);

                if (deliveries.Count == 0) { Console.WriteLine("No deliveries."); return 0; }
                Console.WriteLine($"{"Created (UTC)",-19}  {"Channel",-7}  {"Event",-24}  {"Status",-9}  {"Tries",5}  Last error");
                Console.WriteLine(new string('-', 120));
                foreach (var d in deliveries)
                    Console.WriteLine($"{d.CreatedAtUtc:yyyy-MM-dd HH:mm:ss}  {d.Channel.ToString().ToLowerInvariant(),-7}  " +
                                      $"{CliApi.Trunc(d.EventType, 24),-24}  {d.Status,-9}  {d.AttemptCount,5}  {CliApi.Trunc(d.LastErrorMessage ?? "-", 50)}");
                return 0;
            });
        });

        return cmd;
    }

    private static Command BuildChannels(Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Option<string> outputOption)
    {
        var cmd = new Command("channels", ChannelsHelp);
        cmd.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;

            return await CliApi.RunAsync(async () =>
            {
                var channels = await CliApi.CreateClient(session).GetNotificationChannelsAsync(ct);
                if (result.GetValue(outputOption) == "json") return CliApi.PrintJson(channels);
                foreach (var c in channels)
                    Console.WriteLine($"{c.Kind.ToString().ToLowerInvariant(),-8} {(c.Available ? "available" : "unavailable: " + c.Reason)}" +
                                      (c.PlainText ? " (warning: SMTP is not encrypted)" : ""));
                return 0;
            });
        });

        return cmd;
    }

    /// <summary>A fields-only update: <c>Targets</c> stays null, so the server keeps every target as it is.</summary>
    internal static SaveNotificationSubscriptionRequest BuildFieldsUpdate(NotificationSubscription existing, string? name,
        WebhookEventFamily family, string[]? events, bool? enabled) => new()
    {
        Name = name ?? existing.Name,
        Family = family,
        EventsJson = events is { Length: > 0 } ? JsonSerializer.Serialize(events, CliJsonContext.Default.StringArray) : existing.EventsJson,
        IsEnabled = enabled ?? existing.IsEnabled,
        Targets = null
    };

    private static Option<string?> FamilyOption(string description, string defaultText)
    {
        var option = new Option<string?>("--family") { Description = $"{description} Choices: {string.Join(", ", Families)}. Default: {defaultText}." };
        option.Aliases.Add("-F");
        option.AcceptOnlyFromAmong(Families);
        return option;
    }

    private static Option<string[]> EventOption(string description)
    {
        // The valid set depends on --family, which System.CommandLine cannot express statically, so the union is
        // accepted here and the combination is checked in the action.
        var option = new Option<string[]>("--event") { Description = $"{description} Valid events by family: {EventsByFamily}", AllowMultipleArgumentsPerToken = true };
        option.Aliases.Add("-e");
        option.AcceptOnlyFromAmong(AllEvents);
        return option;
    }

    private static async Task<bool> RefuseStrayEventsAsync(string[] events, WebhookEventFamily family)
    {
        var strays = events.Where(e => !WellKnownWebhookEvents.EventsFor(family).Contains(e)).ToList();
        if (strays.Count == 0) return false;
        await Console.Error.WriteLineAsync(
            $"error: {string.Join(", ", strays)} not in the {family} family. Valid: {string.Join(", ", WellKnownWebhookEvents.EventsFor(family).Order(StringComparer.Ordinal))}");
        return true;
    }

    internal static async Task<int> NotFoundAsync(NotificationSubscriptionId id)
    {
        await Console.Error.WriteLineAsync($"error: notification subscription {id} not found");
        return 1;
    }

    private static string FormatEvents(string eventsJson)
    {
        try
        {
            var events = JsonSerializer.Deserialize(eventsJson, CliJsonContext.Default.StringArray);
            return events is { Length: > 0 } ? string.Join(",", events) : "all";
        }
        catch (JsonException)
        {
            return eventsJson;
        }
    }

    /// <summary>Targets without personal data: webhook URL host, email recipient count, slack.</summary>
    internal static string DescribeTargets(NotificationSubscription subscription) =>
        string.Join(", ", subscription.Targets.Select(t => (t switch
        {
            WebhookTarget w => "webhook " + (Uri.TryCreate(w.Url, UriKind.Absolute, out var u) ? u.Host : "?"),
            EmailTarget e => $"email {e.Recipients.Count} recipient{(e.Recipients.Count == 1 ? "" : "s")}",
            SlackTarget => "slack",
            _ => t.Channel.ToString().ToLowerInvariant()
        }) + (t.IsEnabled ? "" : " (off)")));

    internal static void Print(NotificationSubscription s)
    {
        Console.WriteLine($"id       {s.Id}");
        Console.WriteLine($"name     {CliApi.Trunc(s.Name, 200)}");
        Console.WriteLine($"family   {s.Family}");
        Console.WriteLine($"events   {FormatEvents(s.EventsJson)}");
        Console.WriteLine($"enabled  {(s.IsEnabled ? "yes" : "no")}");
        foreach (var t in s.Targets)
        {
            var state = t.IsEnabled ? "on" : "off";
            switch (t)
            {
                case WebhookTarget w:
                    Console.WriteLine($"target   {t.Id}  webhook  {state}  {CliApi.Trunc(w.Url, 200)}{(w.HasSecret ? "  (signed)" : "")}");
                    break;
                case EmailTarget e:
                    Console.WriteLine($"target   {t.Id}  email    {state}  {CliApi.Trunc(string.Join(", ", e.Recipients), 400)}" +
                                      (e.IncludeCertificateContact ? "  (+ certificate contact)" : ""));
                    break;
                case SlackTarget k:
                    Console.WriteLine($"target   {t.Id}  slack    {state}  {k.MaskedUrl ?? "(no URL)"}");
                    break;
            }
        }
    }
}
