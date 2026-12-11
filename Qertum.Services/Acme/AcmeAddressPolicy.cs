using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Qertum.Services.Deployment.Probe;

namespace Qertum.Services.Acme;

/// <summary>Outcome of an address check, carrying the reason when the address is denied.</summary>
public readonly record struct AddressDecision(bool Allowed, string? DenyReason)
{
    public static AddressDecision Allow() => new(true, null);
    public static AddressDecision Deny(string reason) => new(false, reason);
}

/// <summary>
/// Decides whether an ACME http-01 challenge may connect to a resolved address.
/// </summary>
public interface IAcmeAddressPolicy
{
    /// <summary>
    /// Evaluates one resolved address against the operator-configured allowlist.
    /// </summary>
    /// <param name="address">The address the connection would actually use.</param>
    /// <param name="host">The hostname it was resolved from, for the message only.</param>
    /// <param name="allowedNetworksJson">
    /// <see cref="CaSettings.AcmeChallengeAllowedNetworksJson"/>. Null or empty denies everything.
    /// </param>
    AddressDecision Evaluate(IPAddress address, string host, string? allowedNetworksJson);
}

public sealed class AcmeAddressPolicy(ILogger<AcmeAddressPolicy> logger) : IAcmeAddressPolicy
{
    /// <summary>
    /// Message shown when no allowlist has been configured. Named explicitly rather than surfacing a
    /// bare connection failure, because after upgrading this is the expected state and an operator
    /// needs to know where to go.
    /// </summary>
    public const string NoNetworksConfigured =
        "No allowed networks are configured. Add one under Settings before ACME challenges can be validated.";

    /// <summary>Maximum number of CIDR entries accepted in the allowlist.</summary>
    public const int MaxEntries = DestinationAddressRules.MaxEntries;

    public AddressDecision Evaluate(IPAddress address, string host, string? allowedNetworksJson)
    {
        ArgumentNullException.ThrowIfNull(address);

        // Compare v4-mapped v6 addresses (::ffff:10.0.0.1) as the v4 address they represent, so an
        // operator's "10.0.0.0/8" entry behaves the same regardless of how the resolver reports it.
        var candidate = DestinationAddressRules.Normalize(address);
        var networks = ParseNetworks(allowedNetworksJson);

        // The rules are shared with the endpoint probe; the texts stay ACME's own.
        return DestinationAddressRules.Evaluate(candidate, networks) switch
        {
            DestinationDecision.Allowed => AddressDecision.Allow(),
            DestinationDecision.AlwaysDenied => AddressDecision.Deny(
                $"Address {candidate} for host '{host}' is link-local and is never permitted."),
            DestinationDecision.NotListed when networks.Count == 0 => AddressDecision.Deny(NoNetworksConfigured),
            DestinationDecision.NotUnicast => AddressDecision.Deny($"Address {candidate} for host '{host}' is not a unicast challenge target."),
            _ => AddressDecision.Deny(
                $"Address {candidate} for host '{host}' is not in the configured allowed networks, or needs an explicit internal network entry.")
        };
    }

    /// <summary>
    /// Parses the stored CIDR list. An unparseable entry matches nothing and is logged, rather than
    /// failing the whole list closed — one typo should not become a total ACME outage. The settings
    /// validator rejects malformed entries on save, so this only arises from a hand-edited database.
    /// </summary>
    private List<IPNetwork> ParseNetworks(string? allowedNetworksJson)
    {
        if (string.IsNullOrWhiteSpace(allowedNetworksJson))
            return [];

        List<string>? entries;
        try
        {
            entries = JsonSerializer.Deserialize<List<string>>(allowedNetworksJson);
        }
        catch (JsonException ex)
        {
            logger.LogWarning(ex, "ACME challenge allowed-networks setting is not valid JSON; treating it as empty.");
            return [];
        }

        if (entries is null)
            return [];

        var networks = new List<IPNetwork>(entries.Count);
        foreach (var entry in entries)
        {
            if (TryParseNetwork(entry, out var network))
                networks.Add(network);
            else
                logger.LogWarning("Ignoring malformed ACME allowed-network entry '{Entry}'.", entry);
        }

        return networks;
    }

    /// <summary>
    /// Parses a CIDR entry. Also accepts a bare address, treating it as a single-host range.
    /// </summary>
    public static bool TryParseNetwork(string? entry, out IPNetwork network) =>
        DestinationAddressRules.TryParseNetwork(entry, out network);
}
