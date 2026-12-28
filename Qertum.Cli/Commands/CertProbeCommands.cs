using System.CommandLine;
using System.Globalization;
using Qertum.Cli.Api;
using Qertum.Cli.Auth;
using Qertum.Services;

namespace Qertum.Cli.Commands;

/// <summary><c>qca cert probe show|history|now|exclude</c>: the endpoint probe of one certificate.</summary>
internal static class CertProbeCommands
{
    public static Command Build(
        Option<string?> apiUrlOption, Option<string?> identityUrlOption, Option<string?> tokenOption, Option<string> outputOption)
    {
        var probe = new Command("probe", "The endpoint probe of one certificate: which certificate its TLS endpoints actually serve.");

        static Argument<Guid> IdArg() => new("id") { Description = "Certificate request ID (GUID). Required." };

        var showId = IdArg();
        var show = new Command("show",
            "Show the probe results of a certificate: per name, address and port the state (Current, Stale, Other, Unreachable, NotAllowed), when it last changed and when it was checked; also whether it is probed at all and why not, and a warning when a revoked or expired certificate is still served.\n" +
            "Read-only.\n" +
            "Needs: certificates.view.\n" +
            "Exit codes: 0 shown; 1 not signed in, request not found or a call failed.\n" +
            "Output: one row per target; --output json prints the report.\n" +
            "Example: qca cert probe show 3f2c9a1e-0000-0000-0000-000000000000");
        show.Arguments.Add(showId);
        show.SetAction(async (result, ct) => await RunAsync(result, apiUrlOption, identityUrlOption, tokenOption, (client, ct2) =>
            RunShowAsync(client, new(result.GetValue(showId)), result.GetValue(outputOption) == "json", Console.Out, Console.Error, ct2), ct));
        probe.Subcommands.Add(show);

        var historyId = IdArg();
        var pageOption = new Option<int>("--page") { Description = "Page number, 100 changes per page (default 1).", DefaultValueFactory = _ => 1 };
        var history = new Command("history",
            "Show how the probe results of a certificate changed, newest first, 100 per page.\n" +
            "Read-only.\n" +
            "Needs: certificates.view.\n" +
            "Exit codes: 0 shown; 1 not signed in, request not found or a call failed.\n" +
            "Output: one row per change (When, Name, Address, Port, From, To); --output json prints the page.\n" +
            "Example: qca cert probe history 3f2c9a1e-0000-0000-0000-000000000000 --page 2");
        history.Arguments.Add(historyId);
        history.Options.Add(pageOption);
        history.SetAction(async (result, ct) => await RunAsync(result, apiUrlOption, identityUrlOption, tokenOption, (client, ct2) =>
            RunHistoryAsync(client, new(result.GetValue(historyId)), result.GetValue(pageOption), result.GetValue(outputOption) == "json", Console.Out, Console.Error, ct2), ct));
        probe.Subcommands.Add(history);

        var nowId = IdArg();
        var now = new Command("now",
            "Queue a probe of the certificate now instead of waiting for the schedule. Changes nothing on the certificate; queues one background job (a second request while one is waiting does nothing) and writes an audit entry (ProbeRequested).\n" +
            "Needs: certificates.view plus being the requester or holding certificates.manage; probing must be switched on.\n" +
            "Exit codes: 0 queued; 1 not signed in, probing off (409), not probeable (422 says why) or a call failed.\n" +
            "Example: qca cert probe now 3f2c9a1e-0000-0000-0000-000000000000");
        now.Arguments.Add(nowId);
        now.SetAction(async (result, ct) => await RunAsync(result, apiUrlOption, identityUrlOption, tokenOption, (client, ct2) =>
            RunNowAsync(client, new(result.GetValue(nowId)), Console.Out, Console.Error, ct2), ct));
        probe.Subcommands.Add(now);

        var excludeId = IdArg();
        var stateArg = new Argument<string>("state") { Description = "on: never probe this certificate; off: probe it again." };
        stateArg.AcceptOnlyFromAmong("on", "off");
        var exclude = new Command("exclude",
            "Set or clear 'never probe' for a certificate. Changes the certificate's probe setting (kept by its renewals) and writes an audit entry (ProbeExclusionChanged) when it changes.\n" +
            "Needs: certificates.view plus being the requester or holding certificates.manage.\n" +
            "Exit codes: 0 set; 1 not signed in, not allowed (403), request not found or a call failed.\n" +
            "Example: qca cert probe exclude 3f2c9a1e-0000-0000-0000-000000000000 on");
        exclude.Arguments.Add(excludeId);
        exclude.Arguments.Add(stateArg);
        exclude.SetAction(async (result, ct) => await RunAsync(result, apiUrlOption, identityUrlOption, tokenOption, (client, ct2) =>
            RunExcludeAsync(client, new(result.GetValue(excludeId)), result.GetValue(stateArg) == "on", Console.Out, Console.Error, ct2), ct));
        probe.Subcommands.Add(exclude);
        return probe;
    }

    private static async Task<int> RunAsync(ParseResult result, Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Func<CertificateRequestsApiClient, CancellationToken, Task<int>> run, CancellationToken ct)
    {
        var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
        if (session is null) return 1;
        return await CliApi.RunAsync(() => run(CliApi.CreateClient(session), ct),
            "changing a certificate's probe needs its requester or certificates.manage");
    }

    private static string When(DateTime utc) => utc.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture);

    internal static async Task<int> RunShowAsync(CertificateRequestsApiClient client, CertificateRequestId id, bool json,
        TextWriter output, TextWriter error, CancellationToken ct)
    {
        var report = await client.GetProbeReportAsync(id, ct);
        if (report is null)
        {
            await error.WriteLineAsync($"error: no certificate request with ID {id}.");
            return 1;
        }
        if (json) return CliApi.PrintJson(report, output);

        if (!report.ProbingEnabled) await output.WriteLineAsync("Probing is switched off.");
        await output.WriteLineAsync(report.Probeable ? "Probeable: yes" : $"Not probeable: {report.NotProbeableReason}");
        if (report.StillServedAfterEnd)
            await output.WriteLineAsync("WARNING: this certificate is revoked or expired and an endpoint still serves it (state Current below).");
        foreach (var note in report.NotProbeableNames)
            await output.WriteLineAsync($"Not probed: {note.Name} ({note.Reason})");
        if (report.Targets.Count == 0)
        {
            await output.WriteLineAsync("No probe results.");
            return 0;
        }
        await output.WriteLineAsync($"{"Name",-40}  {"Address",-39}  {"Port",5}  {"State",-11}  {"Since",-17}  Checked");
        foreach (var t in report.Targets)
        {
            var state = t.UnreachableReason is { } why ? $"{t.State} ({why})" : t.State.ToString();
            await output.WriteLineAsync(
                $"{CliApi.Trunc(t.Name, 40),-40}  {t.Address ?? "-",-39}  {t.Port,5}  {state,-11}  {When(t.StateSinceUtc),-17}  {When(t.LastCheckedUtc)}");
        }
        return 0;
    }

    internal static async Task<int> RunHistoryAsync(CertificateRequestsApiClient client, CertificateRequestId id, int page, bool json,
        TextWriter output, TextWriter error, CancellationToken ct)
    {
        var history = await client.GetProbeHistoryAsync(id, page, ct);
        if (history is null)
        {
            await error.WriteLineAsync($"error: no certificate request with ID {id}.");
            return 1;
        }
        if (json) return CliApi.PrintJson(history, output);
        if (history.Items.Count == 0)
        {
            await output.WriteLineAsync("No changes.");
            return 0;
        }
        await output.WriteLineAsync($"{"When",-17}  {"Name",-40}  {"Address",-39}  {"Port",5}  {"From",-11}  To");
        foreach (var c in history.Items)
            await output.WriteLineAsync(
                $"{When(c.AtUtc),-17}  {CliApi.Trunc(c.Name, 40),-40}  {c.Address ?? "-",-39}  {c.Port,5}  {c.FromState?.ToString() ?? "-",-11}  {c.ToState}");
        if (history.TotalPages > history.Page)
            await output.WriteLineAsync($"page {history.Page} of {history.TotalPages}");
        return 0;
    }

    internal static async Task<int> RunNowAsync(CertificateRequestsApiClient client, CertificateRequestId id,
        TextWriter output, TextWriter error, CancellationToken ct)
    {
        await client.RequestProbeAsync(id, ct);
        await output.WriteLineAsync($"Probe of {id} queued.");
        return 0;
    }

    internal static async Task<int> RunExcludeAsync(CertificateRequestsApiClient client, CertificateRequestId id, bool excluded,
        TextWriter output, TextWriter error, CancellationToken ct)
    {
        var report = await client.SetProbeExclusionAsync(id, excluded, ct);
        await output.WriteLineAsync($"Never probe: {(report.Excluded ? "on" : "off")}");
        return 0;
    }
}
