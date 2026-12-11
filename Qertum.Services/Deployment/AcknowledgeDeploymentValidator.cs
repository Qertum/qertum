using System.Net;
using System.Text.RegularExpressions;
using FluentValidation;

namespace Qertum.Services.Deployment;

/// <summary>Shape of an acknowledgement body; whether it matches the certificate is decided by <see cref="DeploymentAcknowledgements"/>.</summary>
public sealed partial class AcknowledgeDeploymentValidator : AbstractValidator<AcknowledgeDeploymentRequest>
{
    /// <summary>Creates the rules.</summary>
    public AcknowledgeDeploymentValidator()
    {
        RuleFor(r => r.Fingerprint).NotEmpty()
            .Must(f => DeploymentAcknowledgements.NormalizeFingerprint(f) is not null)
            .WithMessage("Fingerprint must be the SHA-256 of the leaf certificate: 64 hex characters, colons allowed.");
        RuleFor(r => r.Name).NotEmpty()
            .MaximumLength(DeploymentObservation.MaxIdentifierLength)
            .Must(n => n is null || NamePattern().IsMatch(n))
            .WithMessage("Name must be a DNS name or IP address without wildcards.");
        RuleFor(r => r.Address).NotEmpty()
            .Must(a => a is null || IPAddress.TryParse(a, out _))
            .WithMessage("Address must be an IP address.");
    }

    [GeneratedRegex("^[A-Za-z0-9._:-]+$")]
    private static partial Regex NamePattern();
}
