using System.CommandLine;
using System.Globalization;
using System.Text.Json;
using Qertum.Cli.Agent;
using Qertum.Cli.Api;
using Qertum.Cli.Auth;
using Qertum.Services;

namespace Qertum.Cli.Commands;

/// <summary><c>qca agent</c>: long-running deployment reporting from a network Qertum cannot reach.</summary>
internal static class AgentCommands
{
    public static Command Build(Option<string?> apiUrlOption, Option<string?> identityUrlOption, Option<string?> tokenOption, Option<string> outputOption)
    {
        var configOption = new Option<string?>("--config", "-c")
        {
            Description = $"Configuration file. Default: {(OperatingSystem.IsWindows() ? @"%ProgramData%\Qertum\agent.json" : "/etc/qertum/agent.json")}.",
            Recursive = true
        };
        var onceOption = new Option<bool>("--once") { Description = "Check and report once, print the result per target and stop. For testing the configuration." };
        var cmd = new Command("agent",
            "Run as an agent: check the TLS endpoints, certificate files and Windows stores listed in a local file, and report the certificates found to Qertum. For servers Qertum cannot reach.\n" +
            "Runs until stopped. Makes outgoing HTTPS calls only and listens on no port. Never reads or sends a private key. While Qertum cannot be reached, reports wait on disk and are sent later.\n" +
            "Changes in Qertum: deployment reports, and an audit entry (DeploymentReported) when the certificate at a target changes.\n" +
            "Needs: a client of its own (client credentials) with deployments.report and nothing else. Does not use the 'qca auth login' session, --token, --api-url or --identity-url.\n" +
            "Exit codes: 0 stopped, or with --once everything was checked and reported; 1 the configuration is not valid, another agent uses the same state directory, or with --once a check or report failed.\n" +
            "Example: qca agent --once --config ./agent.json");
        cmd.Options.Add(configOption);
        cmd.Options.Add(onceOption);
        var serviceOption = new Option<bool>("--service") { Description = "Windows only: run under the service manager and write the log to agent.log in the state directory. For the installed service, not for a console." };
        cmd.Options.Add(serviceOption);
        cmd.SetAction(async (result, ct) =>
        {
            var (config, once) = (result.GetValue(configOption), result.GetValue(onceOption));
            if (!result.GetValue(serviceOption)) return await RunAsync(config, once, Console.Out, Console.Error, ct);
            if (OperatingSystem.IsWindows() && !once) return AgentWindowsService.Run(config);
            await Console.Error.WriteLineAsync("error: --service works on Windows only, and not together with --once.");
            return 1;
        });

        var status = new Command("status",
            "Show how the agent on this machine is doing: last check, last report, waiting reports and the result per target. Reads local files only; run it as the agent's account or an administrator.\n" +
            "Needs: read access to the agent's configuration and state directory. No sign-in.\n" +
            "Exit codes: 0 healthy; 1 not running, reports not delivered, a target failed, a renewal is not installed, or the files cannot be read.\n" +
            "Example: qca agent status");
        status.SetAction((result, _) => Task.FromResult(Status(result.GetValue(configOption), result.GetValue(outputOption) == "json", Console.Out, Console.Error)));
        cmd.Subcommands.Add(status);

        var list = new Command("list",
            "List the agents that report to Qertum: last report, whether an agent has gone silent (no report for more than two intervals) and whether its client has more access than it needs. Agents run with --once are not listed.\n" +
            "Read-only.\n" +
            "Needs: settings.edit (your own sign-in, not the agent's client).\n" +
            "Exit codes: 0 shown; 1 not signed in, not allowed or a call failed.\n" +
            "Example: qca agent list");
        list.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;
            return await CliApi.RunAsync(() => RunListAsync(CliApi.CreateClient(session), result.GetValue(outputOption) == "json", Console.Out, ct),
                "requires settings.edit");
        });
        cmd.Subcommands.Add(list);

        var idArg = new Argument<Guid>("id") { Description = "Agent ID (GUID) from 'qca agent list --output json'. Required." };
        var remove = new Command("remove",
            "Remove an agent that was taken out of use from the list. Deletes its reports; observations on certificates stay. Writes an audit entry (DeploymentAgentRemoved).\n" +
            "Does not block the client: an agent that still runs comes back with its next report. To shut it out, remove its client in the identity provider.\n" +
            "Needs: settings.edit.\n" +
            "Exit codes: 0 removed; 1 no such agent, not signed in, not allowed or a call failed.\n" +
            "Example: qca agent remove 3f2c9a1e-0000-0000-0000-000000000000");
        remove.Arguments.Add(idArg);
        remove.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;
            return await CliApi.RunAsync(() => RunRemoveAsync(CliApi.CreateClient(session), result.GetValue(idArg), Console.Out, Console.Error, ct),
                "requires settings.edit");
        });
        cmd.Subcommands.Add(remove);
        return cmd;
    }

    internal static async Task<int> RunAsync(string? configPath, bool once, TextWriter output, TextWriter error, CancellationToken ct,
        HttpMessageHandler? handler = null)
    {
        try
        {
            var config = AgentConfig.Load(configPath ?? AgentConfig.DefaultPath);
            WarnIfReadable(config.ClientSecretFile, error);
            var store = new AgentStateStore(config.StateDirectory!);
            using var held = store.TryLock();
            if (held is null)
            {
                await error.WriteLineAsync($"error: another agent is using {config.StateDirectory}. Stop it first.");
                return 1;
            }

            using var reporter = new AgentReporter(config, TimeProvider.System, handler, running: !once);
            var runner = new AgentRunner(config, store, reporter, TimeProvider.System, output);
            runner.Resume();
            if (!once)
            {
                await runner.RunAsync(ct);
                return 0;
            }

            await runner.CheckAsync(ct);
            var delivered = await runner.DeliverAsync(ct);
            WriteTargets(runner.State.Targets, output);
            return delivered && runner.State.Targets.All(t => t.Error is null) ? 0 : 1;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return 0;
        }
        catch (Exception ex) when (ex is AgentConfigException or IOException or UnauthorizedAccessException)
        {
            await error.WriteLineAsync($"error: {ex.Message}");
            return 1;
        }
    }

    internal static async Task<int> RunListAsync(CertificateRequestsApiClient client, bool json, TextWriter output, CancellationToken ct)
    {
        var agents = await client.GetDeploymentAgentsAsync(ct);
        if (json) return CliApi.PrintJson(agents, output);
        if (agents.Count == 0)
        {
            await output.WriteLineAsync("No agents.");
            return 0;
        }
        await output.WriteLineAsync($"{"Agent",-32}  {"Last report",-20}  {"Status",-9}  {"Targets",7}  {"Outdated",8}  {"Unknown",7}  Too much access");
        foreach (var a in agents)
            await output.WriteLineAsync($"{CliApi.Trunc(a.Name, 32),-32}  {Time(a.LastReportUtc),-20}  {(a.Silent ? "silent" : "reporting"),-9}  {a.Targets,7}  {a.RenewalAvailable,8}  {a.Unknown,7}  {(a.ExcessPermissions.Count == 0 ? "-" : string.Join(", ", a.ExcessPermissions))}");
        return 0;
    }

    internal static async Task<int> RunRemoveAsync(CertificateRequestsApiClient client, Guid id, TextWriter output, TextWriter error, CancellationToken ct)
    {
        if (!await client.RemoveDeploymentAgentAsync(id, ct))
        {
            await error.WriteLineAsync($"error: no agent with ID {id}.");
            return 1;
        }
        await output.WriteLineAsync("Removed.");
        return 0;
    }

    internal static int Status(string? configPath, bool json, TextWriter output, TextWriter error)
    {
        AgentStatus status;
        try
        {
            var config = AgentConfig.Load(configPath ?? AgentConfig.DefaultPath);
            status = AgentStatus.From(new AgentStateStore(config.StateDirectory!).Load(), config.IntervalMinutes, TimeProvider.System.GetUtcNow().UtcDateTime);
        }
        catch (Exception ex) when (ex is AgentConfigException or IOException or UnauthorizedAccessException or JsonException)
        {
            error.WriteLine($"error: {ex.Message}");
            return 1;
        }

        if (json)
        {
            CliApi.PrintJson(status, output);
        }
        else
        {
            output.WriteLine($"Status:       {(status.Healthy ? "healthy" : "needs attention")}");
            output.WriteLine($"Last check:   {Time(status.LastCheckUtc)}");
            output.WriteLine($"Last report:  {Time(status.LastReportUtc)}");
            output.WriteLine($"Waiting:      {status.WaitingReports} reports");
            foreach (var problem in status.Problems) output.WriteLine($"  - {problem}");
            WriteTargets(status.Targets, output);
        }
        return status.Healthy ? 0 : 1;
    }

    private static string Time(DateTime? time) => time?.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture) ?? "never";

    private static void WriteTargets(IReadOnlyList<TargetResult> targets, TextWriter output)
    {
        if (targets.Count == 0) return;
        output.WriteLine();
        output.WriteLine($"{"Target",-50} {"Result",-22} SHA-256");
        foreach (var target in targets)
            output.WriteLine($"{CliApi.Trunc(target.Target, 50),-50} {(target.Error is null ? target.State?.ToString() ?? "not reported yet" : "check failed"),-22} {target.Fingerprint ?? target.Error}");
    }

    private static void WarnIfReadable(string secretFile, TextWriter error)
    {
        if (OperatingSystem.IsWindows() || !File.Exists(secretFile)) return;
        if ((File.GetUnixFileMode(secretFile) & UnixFileMode.OtherRead) != 0)
            error.WriteLine($"warning: every user on this machine can read {secretFile}. Run: chmod o-r {secretFile}");
    }
}
