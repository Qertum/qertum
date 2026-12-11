using System.CommandLine;
using System.Globalization;
using Qertum.Cli.Api;
using Qertum.Cli.Auth;
using Qertum.Services;

namespace Qertum.Cli.Commands;

/// <summary><c>qca data-subject export|erase|execute</c>: GDPR access and erasure requests (admin).</summary>
internal static class DataSubjectCommands
{
    private const string Matching =
        "Matching is exact: --name and --email ignore case, --subject is compared as is, --address in its normalized form. ";

    public static Command Build(
        Option<string?> apiUrlOption, Option<string?> identityUrlOption, Option<string?> tokenOption, Option<string> outputOption)
    {
        var root = new Command("data-subject", "Find, export and erase one person's data in the CA database (GDPR access and erasure requests).");

        Option<string?> Name() => new("--name") { Description = "A user or display name as recorded: requester, note author, approver, audit actor, EST user name." };
        Option<string?> Subject() => new("--subject") { Description = "An identity provider subject (sub)." };
        Option<string?> Email() => new("--email") { Description = "An email address: certificate contact, notification recipient, ACME contact." };
        Option<string?> Address() => new("--address") { Description = "An IPv4 or IPv6 address: deployment observations, probe targets, ACME validations." };

        DataSubjectQuery QueryOf(ParseResult r, Option<string?> n, Option<string?> s, Option<string?> e, Option<string?> a) =>
            new(r.GetValue(n), r.GetValue(s), r.GetValue(e), r.GetValue(a));

        {
            var (n, s, e, a) = (Name(), Subject(), Email(), Address());
            var export = new Command("export",
                "List every value the CA database holds for one person, and for each whether an erasure removes it or keeps it and why. " + Matching +
                "The report also names the places outside the CA database (identity service, logs, receivers, backups).\n" +
                "Changes nothing; audited with the fields given and the record count, never the values.\n" +
                "Needs: the admin role (and step-up when it is on).\n" +
                "Exit codes: 0 listed; 1 not signed in or a call failed; 2 none of --name, --subject, --email or --address given.\n" +
                "Example: qca data-subject export --email alice@contoso.example --output json > alice.json");
            foreach (var o in new[] { n, s, e, a }) export.Options.Add(o);
            export.SetAction(async (result, ct) =>
            {
                var query = QueryOf(result, n, s, e, a);
                if (CheckQuery(query, Console.Error) is var bad and not 0) return bad;
                var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
                if (session is null) return 1;
                return await CliApi.RunAsync(() => RunExportAsync(CliApi.CreateClient(session), query, result.GetValue(outputOption) == "json", Console.Out, ct));
            });
            root.Subcommands.Add(export);
        }

        {
            var (n, s, e, a) = (Name(), Subject(), Email(), Address());
            var yes = new Option<bool>("--yes") { Description = "Execute straight after the preview. Default: off (preview only, then run 'qca data-subject execute')." };
            var erase = new Command("erase",
                "Creates an erasure for one person and shows its preview: the values it removes (certificate contact emails, notification recipients, finished deliveries, ACME contacts, observed and probed addresses) and those it keeps with the reason (issued certificate records, audit trail, approvals, bulk operations, notes, EST credentials). " + Matching +
                "Without --yes nothing is erased: run 'qca data-subject execute <id>' within 24 hours. Executing needs a second administrator's approval when two-person approval is on.\n" +
                "Needs: the admin role (and step-up when it is on, for executing).\n" +
                "Exit codes: 0 created (and executed with --yes); 1 not signed in, approval required, or a call failed; 2 none of --name, --subject, --email or --address given.\n" +
                "Example: qca data-subject erase --email alice@contoso.example --address 192.0.2.10");
            foreach (var o in new Option[] { n, s, e, a, yes }) erase.Options.Add(o);
            erase.SetAction(async (result, ct) =>
            {
                var query = QueryOf(result, n, s, e, a);
                if (CheckQuery(query, Console.Error) is var bad and not 0) return bad;
                var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
                if (session is null) return 1;
                return await CliApi.RunAsync(() => RunEraseAsync(CliApi.CreateClient(session), query, result.GetValue(yes),
                    result.GetValue(outputOption) == "json", Console.Out, ct));
            });
            root.Subcommands.Add(erase);
        }

        {
            var id = new Argument<Guid>("id") { Description = "The erasure id 'qca data-subject erase' printed." };
            var execute = new Command("execute",
                "Deletes the erasable values of a pending erasure, once, within 24 hours of creating it. They are removed in one transaction; the stored query is forgotten and only the counts stay.\n" +
                "Needs: the admin role, step-up when it is on, and a second administrator's approval (qca approvals request data-subject-erase --target <id>) when two-person approval is on.\n" +
                "Exit codes: 0 executed; 1 not signed in, approval required, already executed or expired (409), unknown id (404), or a call failed.\n" +
                "Example: qca data-subject execute 3f1d9c0e-0000-4000-8000-000000000001");
            execute.Arguments.Add(id);
            execute.SetAction(async (result, ct) =>
            {
                var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
                if (session is null) return 1;
                return await CliApi.RunAsync(() => RunExecuteAsync(CliApi.CreateClient(session), result.GetValue(id),
                    result.GetValue(outputOption) == "json", Console.Out, ct));
            });
            root.Subcommands.Add(execute);
        }

        return root;
    }

    /// <summary>0 when the query names something, else 2 with a message.</summary>
    internal static int CheckQuery(DataSubjectQuery query, TextWriter error)
    {
        if (!string.IsNullOrWhiteSpace(query.Name) || !string.IsNullOrWhiteSpace(query.Subject)
            || !string.IsNullOrWhiteSpace(query.Email) || !string.IsNullOrWhiteSpace(query.Address))
            return 0;
        error.WriteLine("Give at least one of --name, --subject, --email or --address.");
        return 2;
    }

    internal static async Task<int> RunExportAsync(CertificateRequestsApiClient client, DataSubjectQuery query, bool json, TextWriter output, CancellationToken ct)
    {
        var report = await client.ExportDataSubjectAsync(query, ct);
        if (json) return CliApi.PrintJson(report, output);
        await PrintReportAsync(report, output);
        return 0;
    }

    internal static async Task<int> RunEraseAsync(CertificateRequestsApiClient client, DataSubjectQuery query, bool yes, bool json,
        TextWriter output, CancellationToken ct)
    {
        var created = await client.CreateDataSubjectErasureAsync(query, ct);
        if (!yes)
        {
            if (json) return CliApi.PrintJson(created, output);
            await PrintReportAsync(created.Preview, output);
            var erasable = created.Preview.Records.Count(r => r.Erasable);
            await output.WriteLineAsync(string.Create(CultureInfo.InvariantCulture,
                $"Erasure {created.Id}: {erasable} erasable, {created.Preview.Records.Count - erasable} kept. Nothing is erased yet."));
            await output.WriteLineAsync($"To erase, within 24 hours: qca data-subject execute {created.Id}");
            return 0;
        }
        return await RunExecuteAsync(client, created.Id, json, output, ct);
    }

    internal static async Task<int> RunExecuteAsync(CertificateRequestsApiClient client, Guid id, bool json, TextWriter output, CancellationToken ct)
    {
        var result = await client.ExecuteDataSubjectErasureAsync(id, ct);
        if (json) return CliApi.PrintJson(result, output);
        await output.WriteLineAsync($"Erasure {result.Id} executed.");
        foreach (var (store, count) in result.Erased.Where(c => c.Value > 0))
            await output.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"  {store}: {count}"));
        await output.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"Kept: {result.KeptCount} (run 'qca data-subject export' for the reasons)."));
        return 0;
    }

    private static async Task PrintReportAsync(DataSubjectReport report, TextWriter output)
    {
        if (report.Records.Count == 0)
            await output.WriteLineAsync("No records in the CA database.");
        else
        {
            await output.WriteLineAsync($"{"Store",-24}  {"Field",-22}  {"Value",-30}  {"About",-28}  Erasure");
            foreach (var r in report.Records)
                await output.WriteLineAsync(
                    $"{CliApi.Trunc(r.Store, 24),-24}  {CliApi.Trunc(r.Field, 22),-22}  {CliApi.Trunc(r.Value ?? "-", 30),-30}  {CliApi.Trunc(r.Context ?? "-", 28),-28}  {(r.Erasable ? "erase" : "kept: " + r.KeptReason)}");
            if (report.Truncated)
                await output.WriteLineAsync("More records matched than one report lists; use --output json and narrow the query.");
        }
        await output.WriteLineAsync("Not covered (outside the CA database):");
        foreach (var place in report.NotCovered)
            await output.WriteLineAsync($"  - {place}");
    }
}
