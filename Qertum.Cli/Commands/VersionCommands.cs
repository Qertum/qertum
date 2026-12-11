using System.CommandLine;
using System.Reflection;
using Qertum.Cli.Api;
using Qertum.Cli.Auth;
using Qertum.Services;

namespace Qertum.Cli.Commands;

internal static class VersionCommands
{
    internal sealed record ServerIdentity(string Version, string? Commit);
    internal sealed record VersionOutput(string ClientVersion, ServerIdentity? Server, string ServerStatus, bool? MajorMinorMismatch, UpdateCheckInfo? Update);

    public static Command Build(Option<string?> api, Option<string?> identity, Option<string?> token, Option<string> output)
    {
        var command = new Command("version",
            "Show client and server versions.\nNeeds: a signed-in session for the server version; client version is always available.\n" +
            "Also prints the server's update check state (disabled, development, unreachable, up-to-date, update-available); the state never changes the exit code.\n" +
            "Exit codes: 0 shown; 1 server request failed.\nOutput: --output json prints client and server versions, mismatch status and the update object.\nExample: qca version");
        command.SetAction(async (result, ct) =>
        {
            var assembly = typeof(VersionCommands).Assembly;
            var client = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "dev";
            var isRelease = assembly.GetCustomAttributes<AssemblyMetadataAttribute>().Any(a => a.Key == "QertumReleaseBuild" && a.Value == "true");
            if (!isRelease && !client.StartsWith("dev", StringComparison.Ordinal)) client = "dev";
            var explicitToken = result.GetValue(token) ?? Environment.GetEnvironmentVariable("QERTUM_TOKEN");
            Func<CancellationToken, Task<ServerVersionResponse?>>? getServer = null;
            if (!string.IsNullOrEmpty(explicitToken) || TokenCache.Load() is not null)
            {
                getServer = async cancellationToken =>
                {
                    var session = await SessionResolver.ResolveAsync(result, token, api, identity, cancellationToken);
                    if (session is null) throw new InvalidOperationException("The session is unavailable.");
                    using var apiClient = CliApi.CreateClient(session);
                    return await apiClient.GetServerVersionAsync(cancellationToken);
                };
            }
            return await RunAsync(client, result.GetValue(output) == "json", getServer, Console.Out, Console.Error, ct);
        });
        return command;
    }

    internal static async Task<int> RunAsync(string client, bool json,
        Func<CancellationToken, Task<ServerVersionResponse?>>? getServer, TextWriter output, TextWriter error, CancellationToken ct)
    {
        ServerVersionResponse? server = null;
        var status = "not-signed-in";
        var failed = false;
        if (getServer is not null)
        {
            try
            {
                server = await getServer(ct);
                status = server is null ? "unavailable" : "available";
                failed = server is null;
            }
            catch (Exception ex) when (ex is HttpRequestException or ApiProblemException or UriFormatException or InvalidOperationException or System.Text.Json.JsonException ||
                (ex is OperationCanceledException && !ct.IsCancellationRequested))
            {
                status = "unavailable";
                failed = true;
                await error.WriteLineAsync($"error: server version unavailable — {ex.Message}");
            }
        }
        var mismatch = Compare(client, server?.Version);
        var value = new VersionOutput(client, server is null ? null : new ServerIdentity(server.Version, server.Commit), status, mismatch, server?.Update);
        if (json) CliApi.PrintJson(value, output);
        else
        {
            await output.WriteLineAsync($"Client: {client}");
            await output.WriteLineAsync(server is null ? $"Server: {status}" : $"Server: {server.Version} ({server.Commit ?? "commit unavailable"})");
            if (server?.Update is { } update) await output.WriteLineAsync(UpdateLine(update));
            if (mismatch == true) await error.WriteLineAsync("warning: client and server major or minor versions differ");
        }
        return failed ? 1 : 0;
    }

    internal static string UpdateLine(UpdateCheckInfo update) => update.State switch
    {
        UpdateCheckState.Disabled => "Update: disabled",
        UpdateCheckState.Development => "Update: development",
        UpdateCheckState.UpToDate => $"Update: up-to-date (latest {update.LatestVersion})",
        UpdateCheckState.UpdateAvailable => $"Update: update-available (latest {update.LatestVersion})",
        UpdateCheckState.Unreachable => "Update: unreachable (last success " + (update.LastSuccessUtc is { } when
            ? when.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture) + " UTC"
            : "never") + ")",
        _ => $"Update: {update.State}"
    };

    internal static bool? Compare(string client, string? server)
    {
        static Version? Parse(string? value)
        {
            if (string.IsNullOrEmpty(value) || value.Contains('-')) return null;
            var version = value.Split('+', 2)[0];
            return Version.TryParse(version, out var parsed) && parsed.Build >= 0 && parsed.Revision < 0 ? parsed : null;
        }
        var left = Parse(client);
        var right = Parse(server);
        return left is null || right is null ? null : left.Major != right.Major || left.Minor != right.Minor;
    }
}
