using System.Net;
using Qertum.Services.Deployment.Probe;

namespace Qertum.Services.Deployment.Sites;

/// <summary>A site with its coordinates, as a match returns it.</summary>
/// <param name="Site">The site.</param>
/// <param name="Latitude">Latitude in degrees.</param>
/// <param name="Longitude">Longitude in degrees.</param>
public sealed record SitePlace(SiteRef Site, double Latitude, double Longitude);

/// <summary>Places an address at the site whose range holds it; the most specific prefix wins.</summary>
public sealed class SiteMatcher
{
    private readonly (SitePlace Site, IPNetwork Network)[] ranges;

    private SiteMatcher((SitePlace, IPNetwork)[] ranges) => this.ranges = ranges;

    /// <summary>A matcher over the given ranges.</summary>
    public static SiteMatcher Create(IEnumerable<(SitePlace Site, IPNetwork Network)> ranges) =>
        // Longest prefix first, so the first hit is the most specific.
        new([.. ranges.OrderByDescending(r => r.Network.PrefixLength)]);

    /// <summary>The site holding <paramref name="address"/>, or null (unlocated). IPv4-mapped IPv6 matches as IPv4.</summary>
    public SitePlace? Match(IPAddress address)
    {
        var normalized = DestinationAddressRules.Normalize(address);
        foreach (var (site, network) in ranges)
            if (network.Contains(normalized))
                return site;
        return null;
    }
}
