using System.CommandLine;
using Qertum.Cli.Api;
using Qertum.Cli.Auth;
using Qertum.Services;

namespace Qertum.Cli.Commands;

/// <summary><c>qca cert acknowledge &lt;id&gt;</c>: report that a certificate is installed at a name and address.</summary>
internal static class CertAcknowledgeCommands
{
    public static Command Build(Option<string?> apiUrlOption, Option<string?> identityUrlOption, Option<string?> tokenOption)
    {
        var idArg = new Argument<Guid>("id") { Description = "Certificate request ID (GUID). Required." };
        var fingerprintOption = new Option<string>("--fingerprint")
        {
            Description = "SHA-256 of the installed leaf certificate (DER), hex; colons and case ignored. Required.", Required = true
        };
        var nameOption = new Option<string>("--name")
        {
            Description = "The name the service answers for: one of the certificate's names, or a name one of its wildcard names covers. Required.",
            Required = true
        };
        var addressOption = new Option<string>("--address") { Description = "The IP address the service listens on. Required.", Required = true };
        var cmd = new Command("acknowledge",
            "Report that a certificate is installed: the service at --address answers for --name with it. For targets the endpoint probe cannot reach; meant for installation agents and scripts after a verified install.\n" +
            "Creates a deployment observation marked reported (the target's own claim, never shown as observed); a repeated report moves its last-seen time. Writes an audit entry (DeploymentAcknowledged).\n" +
            "Needs: deployments.report, and being the certificate's owner (the subject that requested it) or an admin. Only an issued certificate; the fingerprint must be this certificate's (or its PQC certificate's).\n" +
            "Exit codes: 0 recorded; 1 not signed in, not allowed (403), request not found, not issued (409), fingerprint or name mismatch (422) or a call failed.\n" +
            "Output: 'Recorded: <name> at <address> (reported).'\n" +
            "Example: qca cert acknowledge 3f2c9a1e-0000-0000-0000-000000000000 --fingerprint 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 --name www.contoso.local --address 192.0.2.10");
        cmd.Arguments.Add(idArg);
        cmd.Options.Add(fingerprintOption);
        cmd.Options.Add(nameOption);
        cmd.Options.Add(addressOption);
        cmd.SetAction(async (result, ct) =>
        {
            var session = await SessionResolver.ResolveAsync(result, tokenOption, apiUrlOption, identityUrlOption, ct);
            if (session is null) return 1;
            var id = new CertificateRequestId(result.GetValue(idArg));
            return await CliApi.RunAsync(() => RunAsync(CliApi.CreateClient(session), id, result.GetValue(fingerprintOption)!,
                    result.GetValue(nameOption)!, result.GetValue(addressOption)!, Console.Out, Console.Error, ct),
                "acknowledging needs deployments.report and being the certificate's owner or an admin");
        });
        return cmd;
    }

    internal static async Task<int> RunAsync(CertificateRequestsApiClient client, CertificateRequestId id, string fingerprint,
        string name, string address, TextWriter output, TextWriter error, CancellationToken ct)
    {
        if (!await client.AcknowledgeDeploymentAsync(id, new AcknowledgeDeploymentRequest(fingerprint, name, address), ct))
        {
            await error.WriteLineAsync($"error: no certificate request with ID {id}.");
            return 1;
        }
        await output.WriteLineAsync($"Recorded: {name} at {address} (reported).");
        return 0;
    }
}
