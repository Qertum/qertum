using System.CommandLine;
using System.Globalization;
using Qertum.Cli.Api;
using Qertum.Cli.Auth;
using Qertum.Services;

namespace Qertum.Cli.Commands;

/// <summary><c>qca sites</c>: named places for private address ranges, so observed addresses can be located.</summary>
internal static class SiteCommands
{
    private const string AdminHint = "changing sites needs the admin role";

    public static Command Build(
        Option<string?> apiUrlOption, Option<string?> identityUrlOption, Option<string?> tokenOption, Option<string> outputOption)
    {
        var sites = new Command("sites",
            "Sites: a name, coordinates and IP ranges. An observed address inside a site's range is placed at that site (the most specific prefix wins); any other private address is unlocated.");

        Task<int> Run(ParseResult result, Func<CertificateRequestsApiClient, Task<int>> body, CancellationToken ct, string? hint = null) =>
            RunAsync(result, apiUrlOption, identityUrlOption, tokenOption, body, hint, ct);
        bool Json(ParseResult result) => result.GetValue(outputOption) == "json";

        var list = new Command("list",
            "List every site with its location and ranges.\n" +
            "Read-only.\n" +
            "Needs: certificates.view.\n" +
            "Exit codes: 0 listed (also when there are none); 1 not signed in or a call failed.\n" +
            "Example: qca sites list");
        list.SetAction((result, ct) => Run(result, client => RunListAsync(client, Json(result), Console.Out, ct), ct));
        sites.Subcommands.Add(list);

        var showId = IdArg();
        var show = new Command("show",
            "Show one site.\n" +
            "Read-only.\n" +
            "Needs: certificates.view.\n" +
            "Exit codes: 0 shown; 1 not signed in, site not found or a call failed.\n" +
            "Example: qca sites show 5a5a5a5a-0000-0000-0000-000000000000");
        show.Arguments.Add(showId);
        show.SetAction((result, ct) => Run(result, client => RunShowAsync(client, new SiteId(result.GetValue(showId)), Json(result), Console.Out, Console.Error, ct), ct));
        sites.Subcommands.Add(show);

        sites.Subcommands.Add(BuildSave("create", null, Run, Json,
            "Create a site. Creates a site with a name (unique ignoring case), coordinates and 1-100 ranges; a range may sit inside another site's range (the most specific prefix wins) but the same range cannot belong to two sites (409). Writes an audit entry (SiteCreated).\n" +
            "Needs: the admin role.\n" +
            "Exit codes: 0 created; 1 not signed in, not allowed (403), invalid input (400), name or range taken (409) or a call failed.\n" +
            "Example: qca sites create --name \"HQ Helsinki\" --lat 60.17 --lon 24.94 --range 10.0.0.0/8 --range fd00::/8"));
        sites.Subcommands.Add(BuildSave("update", IdArg(), Run, Json,
            "Replace a site. Replaces its name, coordinates and every range (it replaces the whole site) with what you pass: a range left out is removed from the site. Writes an audit entry (SiteUpdated) when anything changed.\n" +
            "Needs: the admin role.\n" +
            "Exit codes: 0 replaced (also when unchanged); 1 not signed in, not allowed (403), site not found, invalid input (400), name or range taken (409) or a call failed.\n" +
            "Example: qca sites update 5a5a5a5a-0000-0000-0000-000000000000 --name \"HQ Helsinki\" --lat 60.17 --lon 24.94 --range 10.0.0.0/8"));

        var deleteId = IdArg();
        var yes = new Option<bool>("--yes") { Description = "Delete without asking." };
        yes.Aliases.Add("-y");
        var delete = new Command("delete",
            "Delete a site. Deletes the site and its ranges; addresses it placed become unlocated (no observation is deleted). Asks first unless --yes. Writes an audit entry (SiteDeleted).\n" +
            "Needs: the admin role.\n" +
            "Exit codes: 0 deleted; 1 not signed in, not allowed (403), site not found, not confirmed or a call failed.\n" +
            "Example: qca sites delete 5a5a5a5a-0000-0000-0000-000000000000 --yes");
        delete.Arguments.Add(deleteId);
        delete.Options.Add(yes);
        delete.SetAction((result, ct) => Run(result, client => RunDeleteAsync(client, new SiteId(result.GetValue(deleteId)), result.GetValue(yes),
            IssuerCommands.Confirm, Console.Out, Console.Error, ct), ct, AdminHint));
        sites.Subcommands.Add(delete);
        return sites;
    }

    private static Argument<Guid> IdArg() => new("id") { Description = "Site ID (GUID). Required." };

    private static Command BuildSave(string name, Argument<Guid>? idArg,
        Func<ParseResult, Func<CertificateRequestsApiClient, Task<int>>, CancellationToken, string?, Task<int>> run,
        Func<ParseResult, bool> json, string help)
    {
        var nameOption = new Option<string>("--name") { Description = "Site name, 1-100 characters, unique ignoring case. Required.", Required = true };
        var latOption = new Option<double>("--lat") { Description = "Latitude in degrees, -90 to 90. Required.", Required = true };
        var lonOption = new Option<double>("--lon") { Description = "Longitude in degrees, -180 to 180. Required.", Required = true };
        var rangeOption = new Option<string[]>("--range")
        {
            Description = "A network in CIDR notation (host bits clear) or a single address; repeat for more (1-100). Required.", Required = true
        };
        var command = new Command(name, help);
        if (idArg is not null) command.Arguments.Add(idArg);
        command.Options.Add(nameOption);
        command.Options.Add(latOption);
        command.Options.Add(lonOption);
        command.Options.Add(rangeOption);
        command.SetAction((result, ct) => run(result, client => RunSaveAsync(client,
            idArg is null ? null : new SiteId(result.GetValue(idArg)), result.GetValue(nameOption)!, result.GetValue(latOption),
            result.GetValue(lonOption), result.GetValue(rangeOption) ?? [], json(result), Console.Out, ct), ct, AdminHint));
        return command;
    }

    private static async Task<int> RunAsync(ParseResult result, Option<string?> apiUrlOption, Option<string?> identityUrlOption,
        Option<string?> tokenOption, Func<CertificateRequestsApiClient, Task<int>> body, string? hint, CancellationToken ct)
    {
        var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
        if (session is null) return 1;
        return await CliApi.RunAsync(() => body(CliApi.CreateClient(session)), hint);
    }

    internal static async Task<int> RunListAsync(CertificateRequestsApiClient client, bool json, TextWriter output, CancellationToken ct)
    {
        var sites = await client.ListSitesAsync(ct);
        if (json) return CliApi.PrintJson(sites.ToList(), output);
        if (sites.Count == 0)
        {
            await output.WriteLineAsync("No sites.");
            return 0;
        }
        await output.WriteLineAsync($"{"ID",-36}  {"Name",-30}  {"Lat",9}  {"Lon",10}  Ranges");
        foreach (var s in sites)
            await output.WriteLineAsync($"{s.Id,-36}  {CliApi.Trunc(s.Name, 30),-30}  {Coord(s.Latitude),9}  {Coord(s.Longitude),10}  {string.Join(", ", s.Ranges)}");
        return 0;
    }

    internal static async Task<int> RunShowAsync(CertificateRequestsApiClient client, SiteId id, bool json, TextWriter output, TextWriter error,
        CancellationToken ct)
    {
        var site = await client.GetSiteAsync(id, ct);
        if (site is null)
        {
            await error.WriteLineAsync($"error: no site with ID {id}.");
            return 1;
        }
        return json ? CliApi.PrintJson(site, output) : await PrintAsync(site, output);
    }

    internal static async Task<int> RunSaveAsync(CertificateRequestsApiClient client, SiteId? id, string name, double latitude, double longitude,
        IReadOnlyList<string> ranges, bool json, TextWriter output, CancellationToken ct)
    {
        var body = new SaveSiteRequest(name, latitude, longitude, ranges);
        var site = id is { } existing ? await client.UpdateSiteAsync(existing, body, ct) : await client.CreateSiteAsync(body, ct);
        if (site is null)
        {
            await Console.Error.WriteLineAsync($"error: no site with ID {id}.");
            return 1;
        }
        return json ? CliApi.PrintJson(site, output) : await PrintAsync(site, output);
    }

    internal static async Task<int> RunDeleteAsync(CertificateRequestsApiClient client, SiteId id, bool yes, Func<string, bool> confirm,
        TextWriter output, TextWriter error, CancellationToken ct)
    {
        if (!yes && !confirm($"Delete site {id}? Addresses it placed become unlocated."))
        {
            await error.WriteLineAsync("Not deleted.");
            return 1;
        }
        if (!await client.DeleteSiteAsync(id, ct))
        {
            await error.WriteLineAsync($"error: no site with ID {id}.");
            return 1;
        }
        await output.WriteLineAsync($"Deleted site {id}.");
        return 0;
    }

    private static async Task<int> PrintAsync(SiteInfo site, TextWriter output)
    {
        await output.WriteLineAsync($"ID        {site.Id}");
        await output.WriteLineAsync($"Name      {site.Name}");
        await output.WriteLineAsync($"Location  {Coord(site.Latitude)}, {Coord(site.Longitude)}");
        await output.WriteLineAsync($"Ranges    {string.Join(", ", site.Ranges)}");
        return 0;
    }

    private static string Coord(double value) => value.ToString("0.#####", CultureInfo.InvariantCulture);
}
