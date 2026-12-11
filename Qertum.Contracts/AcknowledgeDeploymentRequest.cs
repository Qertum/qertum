namespace Qertum.Services;

/// <summary>
/// A deployment target's report that it serves a certificate: <c>POST /v1/certificate-requests/{id}/acknowledgements</c>.
/// Stored as a reported observation, never as an observed one.
/// </summary>
/// <param name="Fingerprint">SHA-256 of the installed leaf certificate's DER, hex (colons and case ignored).</param>
/// <param name="Name">The name the target serves the certificate for; one of the certificate's names, or covered by a wildcard name.</param>
/// <param name="Address">The IP address the target serves on, as the target knows it.</param>
public sealed record AcknowledgeDeploymentRequest(string? Fingerprint, string? Name, string? Address);
