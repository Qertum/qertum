using System.Net;
using Microsoft.EntityFrameworkCore;
using Qertum.Services.Deployment.Probe;

namespace Qertum.Services.Deployment;

/// <summary>Outcome of a deployment acknowledgement.</summary>
public enum AcknowledgeOutcome
{
    /// <summary>Stored (or its <c>LastSeenUtc</c> moved).</summary>
    Recorded,

    /// <summary>The request is not <c>Issued</c>.</summary>
    NotIssued,

    /// <summary>The fingerprint is neither the leaf nor the PQC leaf of the request.</summary>
    FingerprintMismatch,

    /// <summary>The name is not one of the certificate's names, nor covered by one of its wildcard names.</summary>
    NameMismatch
}

/// <summary>
/// Records what a deployment target reports about itself as an <see cref="DeploymentObservationSource.Acknowledgement"/>.
/// The caller has already checked the permission and that the request exists and belongs to the caller.
/// </summary>
public sealed class DeploymentAcknowledgements(CertificateRequestDbContext db, DeploymentEvents events, IAuditLogService auditLog)
{
    /// <summary>Lowercase hex without colons, or null when it is not 32 bytes of hex.</summary>
    public static string? NormalizeFingerprint(string? fingerprint)
    {
        if (fingerprint is null) return null;
        var hex = fingerprint.Trim().Replace(":", "", StringComparison.Ordinal).ToLowerInvariant();
        return hex.Length == 64 && hex.All(char.IsAsciiHexDigit) ? hex : null;
    }

    /// <summary>
    /// True when <paramref name="name"/> (normalized) is one of <paramref name="certificateNames"/>, or a wildcard name
    /// <c>*.suffix</c> covers it with exactly one label in place of the star.
    /// </summary>
    public static bool NameCovered(string name, IEnumerable<string> certificateNames)
    {
        foreach (var candidate in certificateNames)
        {
            if (string.Equals(candidate, name, StringComparison.Ordinal))
                return true;
            if (candidate.StartsWith("*.", StringComparison.Ordinal))
            {
                var suffix = candidate[1..];
                if (name.Length > suffix.Length && name.EndsWith(suffix, StringComparison.Ordinal)
                    && !name.AsSpan(0, name.Length - suffix.Length).Contains('.'))
                    return true;
            }
        }
        return false;
    }

    /// <summary>Checks the report against the certificate and records it; audited <c>DeploymentAcknowledged</c> when recorded.</summary>
    /// <param name="id">The certificate request, known to exist.</param>
    /// <param name="body">A body that passed <see cref="AcknowledgeDeploymentValidator"/>.</param>
    /// <param name="performedBy">The caller's mapped name, for the audit entry.</param>
    /// <param name="ct">Cancellation.</param>
    public async Task<AcknowledgeOutcome> AcknowledgeAsync(CertificateRequestId id, AcknowledgeDeploymentRequest body, string performedBy,
        CancellationToken ct = default)
    {
        var row = await db.CertificateRequests.AsNoTracking().Where(r => r.Id == id)
            .Select(r => new { r.Status, r.CommonName, r.LeafSha256, r.PqcLeafSha256 })
            .SingleAsync(ct);
        if (row.Status != CertificateRequestStatus.Issued)
            return AcknowledgeOutcome.NotIssued;

        var fingerprint = NormalizeFingerprint(body.Fingerprint);
        if (fingerprint is null || (fingerprint != row.LeafSha256 && fingerprint != row.PqcLeafSha256))
            return AcknowledgeOutcome.FingerprintMismatch;

        var name = CertificateMatchData.NormalizeName(body.Name!);
        var names = await db.CertificateNames.AsNoTracking().Where(n => n.CertificateRequestId == id).Select(n => n.Name).ToListAsync(ct);
        if (!NameCovered(name, names))
            return AcknowledgeOutcome.NameMismatch;

        await events.RecordEvidenceAsync(id, DeploymentObservationSource.Acknowledgement, IPAddress.Parse(body.Address!), name, ct);
        // The address stays out of the audit text: for a device it is personal data, and the observation holds it.
        await auditLog.LogAsync("DeploymentAcknowledged", performedBy, (Guid)id, row.CommonName,
            detail: $"reported installed for {name}", cancellationToken: ct);
        return AcknowledgeOutcome.Recorded;
    }
}
