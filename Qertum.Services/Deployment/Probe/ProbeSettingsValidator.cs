using FluentValidation;

namespace Qertum.Services.Deployment.Probe;

/// <summary>Validates <c>PUT /v1/settings/probe</c>: what is stored must parse, so nothing is silently dropped later.</summary>
public sealed class ProbeSettingsValidator : AbstractValidator<ProbeSettingsRequest>
{
    /// <summary>Creates the validator.</summary>
    public ProbeSettingsValidator()
    {
        RuleFor(r => r.Enabled).NotNull().WithMessage("enabled must be true or false.");
        RuleFor(r => r.AllowedNetworks).Must(list =>
                DestinationAddressRules.TryParseNetworks(list ?? [], out _, out _))
            .WithMessage(r => DestinationAddressRules.TryParseNetworks(r.AllowedNetworks ?? [], out _, out var error) ? "" : error!);
        RuleFor(r => r.AllowedNames).Must(list => (list?.Count ?? 0) <= ProbeSettings.MaxNames)
            .WithMessage($"At most {ProbeSettings.MaxNames} names may be listed.");
        RuleForEach(r => r.AllowedNames).Must(BeANameRule)
            .WithMessage("'{PropertyValue}' is not a DNS name or suffix such as .corp.example.");
        RuleFor(r => r.Ports).Must(list => list is null || list.Count is >= 1 and <= ProbeSettings.MaxPorts)
            .WithMessage($"List 1 to {ProbeSettings.MaxPorts} ports.");
        RuleFor(r => r.Ports).Must(list => list is null || list.Distinct().Count() == list.Count)
            .WithMessage("A port is listed twice.");
        RuleForEach(r => r.Ports).InclusiveBetween(1, 65535).WithMessage("A port must be between 1 and 65535.");
    }

    private static bool BeANameRule(string? rule)
    {
        if (string.IsNullOrWhiteSpace(rule)) return false;
        var normalized = ProbeSettings.NormalizeSuffix(rule);
        return normalized.Length is > 0 and <= 253
               && normalized.Split('.').All(label => label.Length is > 0 and <= 63
                   && label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-') && label[0] != '-' && label[^1] != '-');
    }
}
