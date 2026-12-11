using System.Net;
using FluentValidation;
using Qertum.Services.Deployment.Probe;

namespace Qertum.Services.Deployment.Sites;

/// <summary>Shape of a site; name and range ownership across sites are decided by <see cref="SiteService"/> (409).</summary>
public sealed class SaveSiteRequestValidator : AbstractValidator<SaveSiteRequest>
{
    /// <summary>Creates the rules.</summary>
    public SaveSiteRequestValidator()
    {
        RuleFor(r => r.Name).Must(n => !string.IsNullOrWhiteSpace(n)).WithMessage("Name is required.")
            .Must(n => n is null || n.Trim().Length <= Site.MaxNameLength).WithMessage($"Name is at most {Site.MaxNameLength} characters.")
            .Must(n => n is null || !n.Any(char.IsControl)).WithMessage("Name must not contain control characters.");
        RuleFor(r => r.Latitude).NotNull().InclusiveBetween(-90, 90);
        RuleFor(r => r.Longitude).NotNull().InclusiveBetween(-180, 180);
        RuleFor(r => r.Ranges).NotEmpty().WithMessage("At least one range is required.")
            .Must(r => r is null || r.Count <= Site.MaxRanges).WithMessage($"A site holds at most {Site.MaxRanges} ranges.")
            .Custom((ranges, context) =>
            {
                if (ranges is null) return;
                var seen = new HashSet<string>(StringComparer.Ordinal);
                foreach (var entry in ranges)
                {
                    if (!TryParseRange(entry, out var network))
                        context.AddFailure($"'{entry}' is not a network in CIDR notation (host bits clear) or an address.");
                    else if (!seen.Add(network.ToString()))
                        context.AddFailure($"'{entry}' is listed twice.");
                }
            });
    }

    /// <summary>The canonical, sorted ranges of a body that passed validation.</summary>
    public static IReadOnlyList<string> CanonicalRanges(IEnumerable<string> ranges) =>
        [.. ranges.Select(r => TryParseRange(r, out var n) ? n.ToString() : throw new ArgumentException($"Invalid range '{r}'."))
            .Order(StringComparer.Ordinal)];

    /// <summary>
    /// A CIDR network or a bare address (one host). Strict about host bits: <c>10.1.2.3/16</c> is refused rather than
    /// silently widened to <c>10.1.0.0/16</c>, because an operator who typed it may have meant a different prefix.
    /// </summary>
    public static bool TryParseRange(string? entry, out IPNetwork network)
    {
        if (!DestinationAddressRules.TryParseNetwork(entry, out network))
            return false;
        var slash = entry!.IndexOf('/', StringComparison.Ordinal);
        return slash < 0 || (IPAddress.TryParse(entry.AsSpan(0, slash).Trim(), out var given) && given.Equals(network.BaseAddress));
    }
}
