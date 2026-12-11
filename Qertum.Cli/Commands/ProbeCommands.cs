using System.CommandLine;
using Qertum.Cli.Api;
using Qertum.Cli.Auth;
using Qertum.Services;

namespace Qertum.Cli.Commands;

/// <summary><c>qca probe</c>: the opt-in endpoint probe of served certificates.</summary>
internal static class ProbeCommands
{
    public static Command Build(
        Option<string?> apiUrlOption, Option<string?> identityUrlOption, Option<string?> tokenOption, Option<string> outputOption)
    {
        var probe = new Command("probe", "The endpoint probe: which certificate each TLS endpoint actually serves.");
        probe.Subcommands.Add(BuildSettings(apiUrlOption, identityUrlOption, tokenOption, outputOption));
        return probe;
    }

    private static Command BuildSettings(
        Option<string?> apiUrlOption, Option<string?> identityUrlOption, Option<string?> tokenOption, Option<string> outputOption)
    {
        var command = new Command("settings", "Whether the CA probes endpoints, and where it may connect.");

        var show = new Command("show", ShowHelp);
        show.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;
            return await CliApi.RunAsync(async () =>
            {
                var settings = await CliApi.CreateClient(session).GetProbeSettingsAsync(ct);
                return Print(settings, result.GetValue(outputOption), "Endpoint probe");
            }, "reading the probe settings needs settings.edit");
        });
        command.Subcommands.Add(show);

        var enabledOption = new Option<string>("--enabled") { Description = "Probing on or off. Required.", Required = true };
        enabledOption.AcceptOnlyFromAmong("on", "off");
        var networkOption = new Option<string[]>("--network")
        {
            Description = "A CIDR or address the probe may connect to; repeat for more (at most 50). Omitted: none, so nothing is probed.",
            AllowMultipleArgumentsPerToken = false
        };
        var nameOption = new Option<string[]>("--name")
        {
            Description = "A DNS name or suffix (such as .corp.example) a probed name must match; repeat for more (at most 50). Omitted: any name."
        };
        var portOption = new Option<int[]>("--port")
        {
            Description = "A port to probe, 1-65535; repeat for more (at most 10). Omitted: 443."
        };
        var set = new Command("set", SetHelp);
        set.Options.Add(enabledOption);
        set.Options.Add(networkOption);
        set.Options.Add(nameOption);
        set.Options.Add(portOption);
        set.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;
            return await CliApi.RunAsync(async () =>
            {
                var updated = await CliApi.CreateClient(session).SetProbeSettingsAsync(new ProbeSettingsRequest
                {
                    Enabled = result.GetValue(enabledOption) == "on",
                    AllowedNetworks = [.. result.GetValue(networkOption) ?? []],
                    AllowedNames = [.. result.GetValue(nameOption) ?? []],
                    Ports = result.GetValue(portOption) is { Length: > 0 } ports ? [.. ports] : null
                }, ct);
                return Print(updated, result.GetValue(outputOption), "Endpoint probe is now");
            }, "changing the probe settings needs the admin role");
        });
        command.Subcommands.Add(set);
        return command;
    }

    private static int Print(ProbeSettingsResponse settings, string? output, string lead)
    {
        if (output == "json") return CliApi.PrintJson(settings);
        Console.WriteLine($"{lead}: {(settings.Enabled ? "on" : "off")}");
        Console.WriteLine($"Networks: {(settings.AllowedNetworks.Count == 0 ? "(none: nothing is probed)" : string.Join(", ", settings.AllowedNetworks))}");
        Console.WriteLine($"Names:    {(settings.AllowedNames.Count == 0 ? "(any)" : string.Join(", ", settings.AllowedNames))}");
        Console.WriteLine($"Ports:    {string.Join(", ", settings.Ports)}");
        return 0;
    }

    private const string ShowHelp =
        "Show the endpoint probe settings: on or off, the networks the probe may connect to, the names and the ports.\n\n" +
        "Changes nothing.\n" +
        "Needs: settings.edit or the admin role.\n" +
        "Exit codes: 0 shown; 1 not signed in or the call failed (403 when you lack the permission).\n" +
        "Output: --output json prints {\"enabled\",\"allowedNetworks\",\"allowedNames\",\"ports\"}.\n" +
        "Example: qca probe settings show";

    private const string SetHelp =
        "Turn the endpoint probe on or off and set where it may connect.\n\n" +
        "When on, the CA makes outbound TLS connections to the names in its issued certificates, only to addresses inside the listed networks, and records which certificate each endpoint serves. With no network listed it probes nothing; a private, loopback or shared range needs its own entry (0.0.0.0/0 does not include it); link-local is never probed. This replaces every probe setting: an option left out empties its list (ports fall back to 443). Changes the CA setting; when anything actually changes it writes an audit entry with the old and new lists (ProbeSettingsChanged) and raises a webhook carrying only the counts. It does not ask for confirmation, and one administrator decides (no second approval); with step-up enabled it needs a recent second factor.\n" +
        "Needs: the admin role (not a grantable permission).\n" +
        "Exit codes: 0 set; 1 not signed in, a refused value (400 names it), or the call failed (403 means you are not admin).\n" +
        "Output: --output json prints the stored settings.\n" +
        "Example: qca probe settings set --enabled on --network 10.0.0.0/8 --name .corp.example --port 443";
}
