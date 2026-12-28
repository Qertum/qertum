using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;

namespace Qertum.Services;

/// <summary>What Qertum answers an agent about the certificate it reported.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<DeploymentReportState>))]
public enum DeploymentReportState
{
    /// <summary>Qertum issued the certificate and has issued nothing newer to replace it.</summary>
    Current,

    /// <summary>Qertum issued the certificate and a newer one that replaces it: the renewal is not installed there.</summary>
    RenewalAvailable,

    /// <summary>Qertum did not issue the certificate.</summary>
    Unknown
}

/// <summary>
/// One certificate an agent found in use: <c>POST /v1/deployment-reports</c>. Identified by fingerprint, so the agent
/// needs no request ID. The agent's own claim; stored as reported, never as observed.
/// </summary>
/// <param name="Fingerprint">SHA-256 of the leaf certificate's DER, hex (colons and case ignored).</param>
/// <param name="CertificateNames">The certificate's own names (SANs, or the common name), kept only when Qertum did not issue it.</param>
/// <param name="Name">The name the target answers for.</param>
/// <param name="Address">The IP address of the target.</param>
/// <param name="Port">The TCP port the certificate was served on; null for a certificate file or store.</param>
/// <param name="SeenAtUtc">When the agent saw it (UTC), for a report delivered late; null means now.</param>
/// <param name="IntervalMinutes">Sent by a running agent only: minutes between its checks, so that silence can be noticed.</param>
public sealed record DeploymentReportRequest(string? Fingerprint, IReadOnlyList<string>? CertificateNames, string? Name, string? Address,
    int? Port, DateTime? SeenAtUtc, int? IntervalMinutes = null)
{
    /// <summary>Most certificate names in one report.</summary>
    public const int MaxNames = 100;

    /// <summary>Oldest sighting that is accepted, in days.</summary>
    public const int MaxAgeDays = 30;
}

/// <summary>The answer to a <see cref="DeploymentReportRequest"/>: the state of the reported certificate and nothing about any other.</summary>
/// <param name="State">What Qertum knows about it.</param>
/// <param name="ExcessPermissions">What the caller's own token allows beyond <c>deployments.report</c>; left out when nothing.</param>
public sealed record DeploymentReportResponse(DeploymentReportState State,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? ExcessPermissions = null);

/// <summary>The latest report of one agent for one name, address and port.</summary>
public sealed class DeploymentReport
{
    /// <summary>Longest stored reporter subject or name.</summary>
    public const int MaxReporterLength = 200;

    /// <summary>Row identifier.</summary>
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>The reporting client's token subject.</summary>
    [StringLength(MaxReporterLength)]
    public string ReporterSubject { get; set; } = string.Empty;

    /// <summary>The name the target answers for.</summary>
    [StringLength(DeploymentObservation.MaxIdentifierLength)]
    public string Name { get; set; } = string.Empty;

    /// <summary>The target's address.</summary>
    [StringLength(DeploymentObservation.MaxAddressLength)]
    public string Address { get; set; } = string.Empty;

    /// <summary>The TCP port; 0 for a certificate file or store (not null, so the unique index covers it).</summary>
    public int Port { get; set; }

    /// <summary>SHA-256 (lowercase hex) of the reported leaf.</summary>
    [StringLength(64)]
    public string Fingerprint { get; set; } = string.Empty;

    /// <summary>The certificate request it belongs to; null for a certificate Qertum did not issue.</summary>
    public CertificateRequestId? CertificateRequestId { get; set; }

    /// <summary>The state answered to the latest report.</summary>
    public DeploymentReportState State { get; set; }

    /// <summary>The certificate's names, one per line, for <see cref="DeploymentReportState.Unknown"/>; empty otherwise.</summary>
    public string CertificateNames { get; set; } = string.Empty;

    /// <summary>Since when this certificate has been reported here (UTC).</summary>
    public DateTime SinceUtc { get; set; }

    /// <summary>When the agent last saw it (UTC).</summary>
    public DateTime LastSeenUtc { get; set; }
}
