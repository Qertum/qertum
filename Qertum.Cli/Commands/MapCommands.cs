using System.CommandLine;
using System.Globalization;
using Qertum.Cli.Api;
using Qertum.Cli.Auth;
using Qertum.Services;

namespace Qertum.Cli.Commands;

/// <summary><c>qca map list</c>: the deployment map as a table, for headless installations.</summary>
internal static class MapCommands
{
    public static Command Build(
        Option<string?> apiUrlOption, Option<string?> identityUrlOption, Option<string?> tokenOption, Option<string> outputOption)
    {
        var issuerOption = new Option<Guid?>("--issuer") { Description = "Only certificates of this issuer (issuer ID, GUID)." };
        var templateOption = new Option<string?>("--template") { Description = "Only this certificate type (template key, case ignored), for example WebServer." };
        var teamOption = new Option<string?>("--owner-team") { Description = "Only certificates whose metadata names this owner team (case ignored)." };
        var stateOption = new Option<string?>("--state") { Description = "Only certificates in this state at a place: current, stale, unreachable or observed." };
        stateOption.AcceptOnlyFromAmong("current", "stale", "unreachable", "observed", "Current", "Stale", "Unreachable", "Observed");

        var map = new Command("map", "Where issued certificates are deployed: the data of the web UI's deployment map.");
        var list = new Command("list",
            "List the places where issued, unexpired certificates were seen or probed: one row per site, or per city the embedded geolocation database gives a public address. State is the worst over the certificates there: stale (a probe found an older or another certificate served), unreachable, current (served), observed (seen, never probed).\n" +
            "Read-only. City-level locations are approximate; private addresses are only placed by sites.\n" +
            "Needs: certificates.view.\n" +
            "Exit codes: 0 shown (also when nothing is placed); 1 not signed in or a call failed.\n" +
            "Output: Place, Located by (site or geolocation), Certificates, Current, Stale, Unreachable, Observed, State, then the count of certificates seen only at unplaced addresses and the geolocation attribution; --output json prints the map with each place's certificates.\n" +
            "Example: qca map list --state stale");
        list.Options.Add(issuerOption);
        list.Options.Add(templateOption);
        list.Options.Add(teamOption);
        list.Options.Add(stateOption);
        list.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;
            DeploymentMapState? state = result.GetValue(stateOption) is { } s ? Enum.Parse<DeploymentMapState>(s, ignoreCase: true) : null;
            IssuerId? issuer = result.GetValue(issuerOption) is { } g ? new IssuerId(g) : null;
            var json = result.GetValue(outputOption) == "json";
            return await CliApi.RunAsync(() => RunListAsync(CliApi.CreateClient(session), issuer, result.GetValue(templateOption),
                result.GetValue(teamOption), state, json, Console.Out, ct));
        });
        map.Subcommands.Add(list);
        return map;
    }

    internal static async Task<int> RunListAsync(
        CertificateRequestsApiClient client, IssuerId? issuer, string? template, string? ownerTeam, DeploymentMapState? state,
        bool json, TextWriter output, CancellationToken ct)
    {
        var map = await client.GetDeploymentMapAsync(issuer, template, ownerTeam, state, ct);
        if (json) return CliApi.PrintJson(map, output);
        if (map.Points.Count == 0)
            await output.WriteLineAsync("No places.");
        else
        {
            await output.WriteLineAsync($"{"Place",-40}  {"Located by",-11}  {"Certs",5}  {"Current",7}  {"Stale",5}  {"Unreach.",8}  {"Observed",8}  State");
            foreach (var p in map.Points)
            {
                var place = p.Location.Source == LocationSource.Site || string.IsNullOrEmpty(p.Location.CountryCode)
                    ? p.Location.Name ?? "Unknown"
                    : $"{p.Location.Name}, {p.Location.CountryCode}";
                await output.WriteLineAsync(string.Create(CultureInfo.InvariantCulture,
                    $"{CliApi.Trunc(place, 40),-40}  {(p.Location.Source == LocationSource.Site ? "site" : "geolocation"),-11}  {p.CertificateCount,5}  {p.Current,7}  {p.Stale,5}  {p.Unreachable,8}  {p.Observed,8}  {p.State.ToString().ToLowerInvariant()}"));
            }
        }
        if (map.UnlocatedCertificates > 0)
            await output.WriteLineAsync($"{map.UnlocatedCertificates} certificates were seen only at addresses no site or geolocation places.");
        await output.WriteLineAsync(map.Geolocation.Available ? map.Geolocation.Attribution : "Geolocation is off: only sites are placed.");
        return 0;
    }
}
