using System.Net;
using System.Net.Sockets;

namespace Qertum.Services.Deployment.Probe;

/// <summary>What <see cref="DestinationAddressRules.Evaluate"/> decided for one address.</summary>
public enum DestinationDecision
{
    /// <summary>Inside a listed network that may reach it.</summary>
    Allowed,
    /// <summary>In no listed network (also when nothing is listed).</summary>
    NotListed,
    /// <summary>Link-local, including cloud instance metadata: never reachable, whatever is listed.</summary>
    AlwaysDenied,
    /// <summary>Unspecified or multicast: not a connection target.</summary>
    NotUnicast,
    /// <summary>A local or special-purpose address that only a broader entry (such as 0.0.0.0/0) covers.</summary>
    LocalNeedsExplicitRange
}

/// <summary>
/// The outbound destination rules shared by the ACME challenge client and the endpoint probe: an address is
/// reachable only when an operator listed a network holding it, link-local is never reachable, and a public
/// catch-all never implies internal ranges. Evaluate the exact address a socket connects to, never a name.
/// </summary>
public static class DestinationAddressRules
{
    /// <summary>Most entries one list may hold.</summary>
    public const int MaxEntries = 50;

    // Link-local, including the cloud instance-metadata address. Denied unconditionally: an operator who
    // enters 0.0.0.0/0 must not thereby hand out instance credentials.
    private static readonly IPNetwork Ipv4LinkLocal = new(IPAddress.Parse("169.254.0.0"), 16);
    private static readonly IPNetwork Ipv6LinkLocal = new(IPAddress.Parse("fe80::"), 10);

    // A public catch-all must not implicitly grant access to local or special-purpose networks.
    // Private targets remain possible when an operator lists a range wholly inside one of these networks.
    private static readonly IPNetwork[] ExplicitNetworks =
    [
        IPNetwork.Parse("0.0.0.0/8"), IPNetwork.Parse("10.0.0.0/8"), IPNetwork.Parse("100.64.0.0/10"),
        IPNetwork.Parse("127.0.0.0/8"), IPNetwork.Parse("172.16.0.0/12"), IPNetwork.Parse("192.0.0.0/24"),
        IPNetwork.Parse("192.0.2.0/24"), IPNetwork.Parse("192.168.0.0/16"), IPNetwork.Parse("198.18.0.0/15"),
        IPNetwork.Parse("198.51.100.0/24"), IPNetwork.Parse("203.0.113.0/24"),
        IPNetwork.Parse("::1/128"), IPNetwork.Parse("::/96"), IPNetwork.Parse("64:ff9b::/96"),
        IPNetwork.Parse("64:ff9b:1::/48"), IPNetwork.Parse("100::/64"), IPNetwork.Parse("2001::/32"),
        IPNetwork.Parse("2001:db8::/32"), IPNetwork.Parse("2002::/16"), IPNetwork.Parse("fc00::/7"), IPNetwork.Parse("fec0::/10")
    ];

    /// <summary>Normalizes an IPv4-mapped IPv6 address to the IPv4 address it carries.</summary>
    public static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    /// <summary>
    /// True for a public unicast address: not link-local, unspecified, multicast or broadcast, and in none of the
    /// private and special-purpose networks above. Geolocation looks up only these.
    /// </summary>
    public static bool IsPublicUnicast(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var candidate = Normalize(address);
        if (Ipv4LinkLocal.Contains(candidate) || Ipv6LinkLocal.Contains(candidate)) return false;
        if (candidate.Equals(IPAddress.Any) || candidate.Equals(IPAddress.IPv6Any) || candidate.IsIPv6Multicast
            || candidate.AddressFamily == AddressFamily.InterNetwork && candidate.GetAddressBytes()[0] >= 224)
            return false;
        return !ExplicitNetworks.Any(network => network.Contains(candidate));
    }

    /// <summary>Decides whether a connection to <paramref name="address"/> is allowed by <paramref name="allowed"/>.</summary>
    public static DestinationDecision Evaluate(IPAddress address, IReadOnlyList<IPNetwork> allowed)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(allowed);
        var candidate = Normalize(address);

        if (Ipv4LinkLocal.Contains(candidate) || Ipv6LinkLocal.Contains(candidate))
            return DestinationDecision.AlwaysDenied;
        if (allowed.Count == 0)
            return DestinationDecision.NotListed;
        if (candidate.Equals(IPAddress.Any) || candidate.Equals(IPAddress.IPv6Any) || candidate.IsIPv6Multicast
            || candidate.AddressFamily == AddressFamily.InterNetwork && candidate.GetAddressBytes()[0] >= 224)
            return DestinationDecision.NotUnicast;

        var explicitNetwork = ExplicitNetworks.Where(network => network.Contains(candidate))
            .OrderByDescending(network => network.PrefixLength).Select(network => (IPNetwork?)network).FirstOrDefault();

        var listed = false;
        foreach (var network in allowed)
        {
            if (!network.Contains(candidate)) continue;
            listed = true;
            if (explicitNetwork is null || network.PrefixLength >= explicitNetwork.Value.PrefixLength
                && explicitNetwork.Value.Contains(network.BaseAddress))
                return DestinationDecision.Allowed;
        }
        return listed ? DestinationDecision.LocalNeedsExplicitRange : DestinationDecision.NotListed;
    }

    /// <summary>
    /// Parses a CIDR entry. Also accepts a bare address, treating it as a single-host range, since an
    /// operator typing "10.0.0.5" plainly means that one host.
    /// </summary>
    public static bool TryParseNetwork(string? entry, out IPNetwork network)
    {
        network = default;
        if (string.IsNullOrWhiteSpace(entry))
            return false;
        var trimmed = entry.Trim();
        if (IPNetwork.TryParse(trimmed, out network))
            return true;
        if (IPAddress.TryParse(trimmed, out var single))
        {
            network = new IPNetwork(single, single.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32);
            return true;
        }
        return false;
    }

    /// <summary>Parses a whole list strictly: every entry must parse and there may be at most <see cref="MaxEntries"/>.</summary>
    public static bool TryParseNetworks(IEnumerable<string> entries, out IReadOnlyList<IPNetwork> networks, out string? error)
    {
        var parsed = new List<IPNetwork>();
        networks = parsed;
        foreach (var entry in entries)
        {
            if (parsed.Count == MaxEntries)
            {
                error = $"At most {MaxEntries} networks may be listed.";
                return false;
            }
            if (!TryParseNetwork(entry, out var network))
            {
                error = $"'{entry}' is not a network in CIDR notation or an address.";
                return false;
            }
            parsed.Add(network);
        }
        error = null;
        return true;
    }
}
