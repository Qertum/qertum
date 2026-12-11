using System.CommandLine;
using System.Globalization;
using Qertum.Cli.Api;
using Qertum.Cli.Auth;
using Qertum.Services;

namespace Qertum.Cli.Commands;

/// <summary><c>qca geolocation show</c>: the embedded IP geolocation database.</summary>
internal static class GeolocationCommands
{
    public static Command Build(
        Option<string?> apiUrlOption, Option<string?> identityUrlOption, Option<string?> tokenOption, Option<string> outputOption)
    {
        var geolocation = new Command("geolocation", "The embedded IP geolocation database that places public observed addresses.");
        var show = new Command("show",
            "Show whether the CA has its embedded IP geolocation database (DB-IP Lite city), how old the data is, and the attribution it requires. Lookups run inside the CA; an address is never sent to an online service. Country is reliable, city approximate, cloud addresses resolve to the provider's region, and anycast or CDN addresses say nothing about where a server is.\n" +
            "Read-only.\n" +
            "Needs: certificates.view.\n" +
            "Exit codes: 0 shown (also when geolocation is off); 1 not signed in or a call failed.\n" +
            "Example: qca geolocation show");
        show.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;
            return await CliApi.RunAsync(() => RunShowAsync(CliApi.CreateClient(session), result.GetValue(outputOption) == "json", Console.Out, ct));
        });
        geolocation.Subcommands.Add(show);
        return geolocation;
    }

    internal static async Task<int> RunShowAsync(CertificateRequestsApiClient client, bool json, TextWriter output, CancellationToken ct)
    {
        var info = await client.GetGeolocationInfoAsync(ct);
        if (json) return CliApi.PrintJson(info, output);
        await output.WriteLineAsync($"Geolocation: {(info.Available ? "on" : "off (no database in this installation)")}");
        await output.WriteLineAsync($"Source:      {info.Source}");
        if (info.DatabaseBuildDateUtc is { } built)
            await output.WriteLineAsync($"Data built:  {built.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}");
        await output.WriteLineAsync($"Attribution: {info.Attribution}");
        await output.WriteLineAsync($"Licence:     {info.LicenseUrl}");
        return 0;
    }
}
