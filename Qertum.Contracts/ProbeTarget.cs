using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;

namespace Qertum.Services;

/// <summary>What the endpoint probe found at one name, address and port.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<ProbeState>))]
public enum ProbeState
{
    /// <summary>The endpoint serves this certificate (or the PQC certificate of its pair).</summary>
    Current,
    /// <summary>The endpoint serves an older Qertum certificate for the name: the renewal is not deployed.</summary>
    Stale,
    /// <summary>The endpoint serves a certificate that is neither this one nor an older Qertum one.</summary>
    Other,
    /// <summary>No certificate could be read (see <see cref="ProbeUnreachableReason"/>).</summary>
    Unreachable,
    /// <summary>The name or address is outside the probe allowlist; nothing was sent.</summary>
    NotAllowed
}

/// <summary>Why an endpoint was unreachable.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<ProbeUnreachableReason>))]
public enum ProbeUnreachableReason
{
    /// <summary>The name resolved to no address.</summary>
    NameNotResolved,
    /// <summary>The connection was refused or reset.</summary>
    Refused,
    /// <summary>No connection or no handshake within the timeout.</summary>
    Timeout,
    /// <summary>The TLS handshake failed.</summary>
    TlsFailed
}

/// <summary>The current probe state of one certificate at one name, address and port.</summary>
public sealed class ProbeTarget
{
    /// <summary>Row identifier.</summary>
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>The probed certificate request.</summary>
    public CertificateRequestId CertificateRequestId { get; set; }

    /// <summary>The probed name (a DNS name, or an IP SAN as text).</summary>
    [StringLength(DeploymentObservation.MaxIdentifierLength)]
    public string Name { get; set; } = string.Empty;

    /// <summary>The address connected to; null when the name did not resolve or was not allowed.</summary>
    [StringLength(DeploymentObservation.MaxAddressLength)]
    public string? Address { get; set; }

    /// <summary>The TCP port.</summary>
    public int Port { get; set; }

    /// <summary>What was found.</summary>
    public ProbeState State { get; set; }

    /// <summary>Why it was unreachable, for <see cref="ProbeState.Unreachable"/>.</summary>
    public ProbeUnreachableReason? UnreachableReason { get; set; }

    /// <summary>SHA-256 (lowercase hex) of the served leaf; null when nothing was served.</summary>
    [StringLength(64)]
    public string? ServedFingerprint { get; set; }

    /// <summary>Whether the served intermediates equal a chain Qertum publishes for the issuer; null when nothing was served.</summary>
    public bool? ChainMatches { get; set; }

    /// <summary>True when the served certificate was issued by Qertum (for <see cref="ProbeState.Other"/>: a newer one from another chain).</summary>
    public bool ServedByQertum { get; set; }

    /// <summary>Since when the state (and served fingerprint) has been what it is.</summary>
    public DateTime StateSinceUtc { get; set; }

    /// <summary>When the endpoint was last probed.</summary>
    public DateTime LastCheckedUtc { get; set; }
}

/// <summary>A change of a probe target's state or served certificate.</summary>
public sealed class ProbeStateChange
{
    /// <summary>Row identifier.</summary>
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>The target that changed.</summary>
    public Guid ProbeTargetId { get; set; }

    /// <summary>The state before; null for the first result.</summary>
    public ProbeState? FromState { get; set; }

    /// <summary>The state after.</summary>
    public ProbeState ToState { get; set; }

    /// <summary>SHA-256 of the leaf served after the change, if any.</summary>
    [StringLength(64)]
    public string? ServedFingerprint { get; set; }

    /// <summary>When the change was seen.</summary>
    public DateTime AtUtc { get; set; }
}

/// <summary>One name (DNS SAN, IP SAN as text, or CN when there is no SAN) of an issued certificate; lowercase, no trailing dot.</summary>
public sealed class CertificateName
{
    /// <summary>The certificate request.</summary>
    public CertificateRequestId CertificateRequestId { get; set; }

    /// <summary>The name.</summary>
    [StringLength(DeploymentObservation.MaxIdentifierLength)]
    public string Name { get; set; } = string.Empty;
}

/// <summary>A name of a certificate the probe does not look for, and why (such as a wildcard).</summary>
public sealed record ProbeNameNote(string Name, string Reason);

/// <summary>The current probe result for one (name, address, port) of a certificate.</summary>
public sealed record ProbeTargetInfo(
    string Name, string? Address, int Port, ProbeState State, ProbeUnreachableReason? UnreachableReason,
    string? ServedFingerprint, bool? ChainMatches, bool ServedByQertum, DateTime StateSinceUtc, DateTime LastCheckedUtc);

/// <summary>One change of a probe result.</summary>
public sealed record ProbeStateChangeInfo(
    string Name, string? Address, int Port, ProbeState? FromState, ProbeState ToState, string? ServedFingerprint, DateTime AtUtc);

/// <summary>What the endpoint probe knows about one certificate request: whether it is probed, and the results.</summary>
/// <param name="Probeable">Whether the probe looks for this certificate.</param>
/// <param name="NotProbeableReason">Why not, when it does not.</param>
/// <param name="Excluded">Never probe is set.</param>
/// <param name="ProbingEnabled">Whether probing is switched on at all.</param>
/// <param name="NotProbeableNames">Names that cannot be probed, and why.</param>
/// <param name="Targets">The results per name, address and port.</param>
/// <param name="StillServedAfterEnd">The certificate is revoked or expired and an endpoint still served it when last probed.</param>
public sealed record ProbeReport(
    bool Probeable, string? NotProbeableReason, bool Excluded, bool ProbingEnabled,
    IReadOnlyList<ProbeNameNote> NotProbeableNames, IReadOnlyList<ProbeTargetInfo> Targets, bool StillServedAfterEnd = false);

/// <summary>Body of <c>PUT /v1/certificate-requests/{id}/probe-exclusion</c>.</summary>
public sealed class SetProbeExclusionRequest
{
    /// <summary>True: never probe this certificate. Required.</summary>
    public bool? Excluded { get; init; }
}
