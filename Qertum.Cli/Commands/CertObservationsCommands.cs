using System.CommandLine;
using System.Globalization;
using Qertum.Cli.Api;
using Qertum.Cli.Auth;
using Qertum.Services;

namespace Qertum.Cli.Commands;

/// <summary><c>qca cert observations &lt;id&gt;</c>: where a certificate was seen.</summary>
internal static class CertObservationsCommands
{
    public static Command Build(
        Option<string?> apiUrlOption, Option<string?> identityUrlOption, Option<string?> tokenOption, Option<string> outputOption)
    {
        var idArg = new Argument<Guid>("id") { Description = "Certificate request ID (GUID). Required." };
        var cmd = new Command("observations",
            "Show where a certificate was seen: the address an ACME http-01 validation reached (with the name it proved), the EST peer that enrolled it, when it was Retrieved (downloaded) from the CA, where the endpoint probe found it served, and where the deployment target itself reported it installed (Acknowledgement, marked reported: a claim, not an observation).\n" +
            "Read-only. An observed address is a sighting, not proof the certificate is installed there; rows older than the retention period are removed.\n" +
            "Needs: certificates.view.\n" +
            "Exit codes: 0 shown (also when there is nothing); 1 not signed in, request not found or a call failed.\n" +
            "Output: one row per observation, newest first (Source, Address, Identifier, First seen, Last seen, UTC, Location: 'site NAME' when a site's range holds the address, else 'City, CC' from the embedded geolocation database for a public address, else unlocated); --output json prints the list.\n" +
            "Example: qca cert observations 3f2c9a1e-0000-0000-0000-000000000000");
        cmd.Arguments.Add(idArg);
        cmd.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;
            var id = new CertificateRequestId(result.GetValue(idArg));
            var json = result.GetValue(outputOption) == "json";
            return await CliApi.RunAsync(() => RunAsync(CliApi.CreateClient(session), id, json, Console.Out, Console.Error, ct));
        });
        return cmd;
    }

    internal static async Task<int> RunAsync(
        CertificateRequestsApiClient client, CertificateRequestId id, bool json,
        TextWriter output, TextWriter error, CancellationToken ct)
    {
        var observations = await client.GetObservationsAsync(id, ct);
        if (observations is null)
        {
            await error.WriteLineAsync($"error: no certificate request with ID {id}.");
            return 1;
        }
        if (json) return CliApi.PrintJson(observations.ToList(), output);
        if (observations.Count == 0)
        {
            await output.WriteLineAsync("No observations.");
            return 0;
        }

        static string When(DateTime utc) => utc.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture);
        await output.WriteLineAsync($"{"Source",-26}  {"Address",-39}  {"Identifier",-40}  {"First seen",-17}  {"Last seen",-17}  Location");
        foreach (var o in observations)
            await output.WriteLineAsync(
                $"{(o.Reported ? $"{o.Source} (reported)" : o.Source.ToString()),-26}  {o.Address ?? "-",-39}  {CliApi.Trunc(o.Identifier ?? "-", 40),-40}  {When(o.FirstSeenUtc),-17}  {When(o.LastSeenUtc),-17}  {Place(o)}");
        return 0;
    }

    /// <summary><c>site NAME</c>, <c>City, CC</c> from geolocation, <c>unlocated</c>, or <c>-</c> without an address.</summary>
    private static string Place(DeploymentObservationInfo o) => o.Location switch
    {
        { Source: LocationSource.Site } l => $"site {CliApi.Trunc(l.Name ?? "", 30)}",
        { } l => CliApi.Trunc(string.Join(", ", new[] { l.City, l.CountryCode }.Where(x => !string.IsNullOrEmpty(x))), 40),
        null when o.Address is null => "-",
        _ => "unlocated"
    };
}
