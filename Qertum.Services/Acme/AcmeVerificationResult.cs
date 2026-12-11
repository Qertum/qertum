using System.Net;

namespace Qertum.Services.Acme;

/// <summary>Why a challenge attempt failed. Stored as a diagnostic event's category.</summary>
public enum AcmeChallengeFailure
{
    None,
    AllowlistDenied,
    ConnectionFailed,
    Timeout,
    HttpStatus,
    KeyAuthorizationMismatch,
    DnsNoTxtRecord,
    DnsLookupFailed
}

/// <summary>
/// One verification attempt. <see cref="ErrorDetail"/> is served back to the ACME client in the
/// challenge's error and recorded as a diagnostic, so it never carries the token. <see cref="ConnectedAddress"/> is the
/// address a valid http-01 validation reached (recorded as a deployment observation); null otherwise.
/// </summary>
public readonly record struct AcmeVerificationResult(bool Success, string? ErrorDetail, AcmeChallengeFailure Failure,
    IPAddress? ConnectedAddress = null)
{
    /// <summary>A valid result with no address: dns-01, which connects to nothing.</summary>
    public static AcmeVerificationResult Valid { get; } = new(true, null, AcmeChallengeFailure.None);

    /// <summary>A valid http-01 result carrying the address the validation connected to.</summary>
    public static AcmeVerificationResult ValidFrom(IPAddress? address) => new(true, null, AcmeChallengeFailure.None, address);

    public static AcmeVerificationResult Failed(AcmeChallengeFailure failure, string detail) => new(false, detail, failure);

    /// <summary>The (success, detail) pair, which is what most callers read.</summary>
    public void Deconstruct(out bool success, out string? errorDetail)
    {
        success = Success;
        errorDetail = ErrorDetail;
    }
}
