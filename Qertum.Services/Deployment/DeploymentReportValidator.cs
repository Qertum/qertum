using System.Net;
using System.Text.RegularExpressions;
using FluentValidation;

namespace Qertum.Services.Deployment;

/// <summary>Shape of an agent's report. Certificate names are untrusted text from a foreign certificate: length and control characters only.</summary>
public sealed partial class DeploymentReportValidator : AbstractValidator<DeploymentReportRequest>
{
    /// <summary>Creates the rules.</summary>
    public DeploymentReportValidator(TimeProvider? timeProvider = null)
    {
        var clock = timeProvider ?? TimeProvider.System;
        RuleFor(r => r.Fingerprint).NotEmpty()
            .Must(f => DeploymentAcknowledgements.NormalizeFingerprint(f) is not null)
            .WithMessage("Fingerprint must be the SHA-256 of the leaf certificate: 64 hex characters, colons allowed.");
        RuleFor(r => r.CertificateNames)
            .Must(n => n is null || n.Count <= DeploymentReportRequest.MaxNames)
            .WithMessage($"At most {DeploymentReportRequest.MaxNames} certificate names.");
        RuleForEach(r => r.CertificateNames).NotEmpty().MaximumLength(DeploymentObservation.MaxIdentifierLength)
            .Must(n => n is null || !n.Any(char.IsControl)).WithMessage("A certificate name must not contain control characters.");
        RuleFor(r => r.Name).NotEmpty()
            .MaximumLength(DeploymentObservation.MaxIdentifierLength)
            .Must(n => n is null || NamePattern().IsMatch(n))
            .WithMessage("Name must be a DNS name or IP address without wildcards.");
        RuleFor(r => r.Address).NotEmpty()
            .Must(a => a is null || IPAddress.TryParse(a, out _))
            .WithMessage("Address must be an IP address.");
        RuleFor(r => r.Port).InclusiveBetween(1, 65535);
        RuleFor(r => r.IntervalMinutes).InclusiveBetween(5, 1440);
        RuleFor(r => r.SeenAtUtc)
            .Must(t => t is null || t.Value.ToUniversalTime() >= clock.GetUtcNow().UtcDateTime.AddDays(-DeploymentReportRequest.MaxAgeDays))
            .WithMessage($"SeenAtUtc must not be more than {DeploymentReportRequest.MaxAgeDays} days ago.");
    }

    [GeneratedRegex(@"^[A-Za-z0-9._:-]+\z")]
    private static partial Regex NamePattern();
}
