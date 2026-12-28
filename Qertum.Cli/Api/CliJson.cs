using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Qertum.Cli.Auth;
using Qertum.Cli.Root;
using Qertum.Services;

namespace Qertum.Cli.Api;

/// <summary>
/// qca's JSON. qca is published with Native AOT, where the reflection-based serializer does not exist, so every
/// type qca reads or writes has source-generated metadata: the API contract types in <see cref="ApiJsonContext"/>,
/// qca's own types in <see cref="CliJsonContext"/> (web naming) and <see cref="CliFileJsonContext"/> (the session
/// and offline-root files, which keep their original PascalCase names so existing files still load).
/// </summary>
internal static class CliJson
{
    /// <summary>The <c>--output json</c> form: indented camelCase, for contract types and qca's own records.</summary>
    public static readonly JsonSerializerOptions Print = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        TypeInfoResolver = JsonTypeInfoResolver.Combine(CliJsonContext.Default, ApiJsonContext.Default),
    };

    /// <summary>
    /// Metadata of <typeparamref name="T"/> for <see cref="Print"/>; throws <see cref="NotSupportedException"/> when no
    /// context has it. <c>CliJsonCoverageTests</c> finds every type qca prints this way in the compiled CLI and checks
    /// it resolves, so a missing type fails a test rather than a command.
    /// </summary>
    public static JsonTypeInfo<T> PrintInfo<T>() => (JsonTypeInfo<T>)Print.GetTypeInfo(typeof(T));
}

/// <summary>Source-generated metadata for qca's own JSON with web naming (camelCase).</summary>
[JsonSourceGenerationOptions(JsonSerializerDefaults.Web)]
[JsonSerializable(typeof(OidcDiscoveryDocument))]
[JsonSerializable(typeof(OidcDeviceAuthorizationResponse))]
[JsonSerializable(typeof(OidcTokenResponse))]
[JsonSerializable(typeof(AuthStatusExplicit))]
[JsonSerializable(typeof(AuthStatusLoggedOut))]
[JsonSerializable(typeof(AuthStatusCached))]
[JsonSerializable(typeof(Doctor.DoctorJsonReport))]
[JsonSerializable(typeof(CaApprovalOutput))]
[JsonSerializable(typeof(RevokedIssuerOutput))]
[JsonSerializable(typeof(IssuerStrengthOutput))]
[JsonSerializable(typeof(UpdateCheckOutput))]
[JsonSerializable(typeof(EstPeerRecordingOutput))]
[JsonSerializable(typeof(PqcStageOutput))]
[JsonSerializable(typeof(TwoPersonApprovalOutput))]
[JsonSerializable(typeof(BulkOperationShowOutput))]
[JsonSerializable(typeof(SanProperties))]
[JsonSerializable(typeof(SignPreview))]
[JsonSerializable(typeof(Commands.VersionCommands.VersionOutput))]
// The CLI prints these lists as IReadOnlyList<T>; ApiJsonContext only has the List<T> the client reads.
[JsonSerializable(typeof(IReadOnlyList<AcmeExternalAccountKeyResponse>))]
[JsonSerializable(typeof(IReadOnlyList<AuditLogEntry>))]
[JsonSerializable(typeof(IReadOnlyList<DeploymentAgentInfo>))]
[JsonSerializable(typeof(IReadOnlyList<EstEnrollmentCredentialResponse>))]
[JsonSerializable(typeof(IReadOnlyList<IssuerResponse>))]
[JsonSerializable(typeof(IReadOnlyList<IssuancePolicySummaryResponse>))]
[JsonSerializable(typeof(IReadOnlyList<IssuancePolicyVersionResponse>))]
[JsonSerializable(typeof(IReadOnlyList<PqcExceptionResponse>))]
[JsonSerializable(typeof(IReadOnlyList<Webhook>))]
[JsonSerializable(typeof(IReadOnlyList<NotificationSubscription>))]
[JsonSerializable(typeof(IReadOnlyList<NotificationDeliveryResponse>))]
[JsonSerializable(typeof(IReadOnlyList<NotificationChannelStatus>))]
[JsonSerializable(typeof(Agent.AgentStatus))]
[JsonSerializable(typeof(string[]))]
[JsonSerializable(typeof(JsonElement))]
internal sealed partial class CliJsonContext : JsonSerializerContext;

/// <summary>Source-generated metadata for the files qca keeps on disk: default (PascalCase) names, indented.</summary>
[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(CachedSession))]
[JsonSerializable(typeof(OfflineRootState))]
internal sealed partial class CliFileJsonContext : JsonSerializerContext;

/// <summary><c>qca auth status --output json</c> for an explicit <c>--token</c>.</summary>
internal sealed record AuthStatusExplicit(string Mode, string? Username, List<string> Roles, string? ExpiresAt, string Status);

/// <summary><c>qca auth status --output json</c> with no session.</summary>
internal sealed record AuthStatusLoggedOut(bool LoggedIn);

/// <summary><c>qca auth status --output json</c> for the cached session.</summary>
internal sealed record AuthStatusCached(string Mode, bool LoggedIn, string Username, List<string> Roles, string ApiUrl,
    string IdentityUrl, string ExpiresAt, string Status, string CacheFile);

/// <summary><c>qca ca approval show|set --output json</c>.</summary>
internal sealed record CaApprovalOutput(string CaApproval);

/// <summary><c>qca ca revoked-issuer show|set --output json</c>.</summary>
internal sealed record RevokedIssuerOutput(RevokedIssuerMode RevokedIssuer);

/// <summary><c>qca ca strength show|set --output json</c>.</summary>
internal sealed record IssuerStrengthOutput(IssuerStrengthMode IssuerStrength);
internal sealed record UpdateCheckOutput(string UpdateCheck);
internal sealed record EstPeerRecordingOutput(string EstPeerRecording);

/// <summary><c>qca pqc stage show|set --output json</c>.</summary>
internal sealed record PqcStageOutput(PqcStage PqcStage);

/// <summary><c>qca approvals switch --output json</c>.</summary>
internal sealed record TwoPersonApprovalOutput(string TwoPersonApproval);

/// <summary><c>qca bulk show --output json</c>: the operation and up to 20 failed or skipped items.</summary>
internal sealed record BulkOperationShowOutput(BulkOperationView Operation, List<BulkOperationItemView> ProblemItems);

/// <summary>The <c>propertiesJson</c> of <c>qca requests create --san</c>.</summary>
internal sealed record SanProperties(string[] DnsNames);
