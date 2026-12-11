using System.Net;
using Qertum.Services.Deployment.Probe;

namespace Qertum.Tests.Deployment;

public sealed class DestinationAddressRulesTests
{
    private static IReadOnlyList<IPNetwork> Networks(params string[] entries)
    {
        Assert.True(DestinationAddressRules.TryParseNetworks(entries, out var networks, out var error), error);
        return networks;
    }

    [Theory]
    [InlineData("169.254.169.254")]
    [InlineData("fe80::1")]
    public void Evaluate_LinkLocalAndMetadata_AlwaysDenied(string address) =>
        Assert.Equal(DestinationDecision.AlwaysDenied,
            DestinationAddressRules.Evaluate(IPAddress.Parse(address), Networks("0.0.0.0/0", "::/0", "169.254.0.0/16")));

    [Fact]
    public void Evaluate_PrivateAddress_NeedsARangeInsideTheProtectedNetwork()
    {
        var address = IPAddress.Parse("10.1.2.3");
        Assert.Equal(DestinationDecision.LocalNeedsExplicitRange, DestinationAddressRules.Evaluate(address, Networks("0.0.0.0/0")));
        Assert.Equal(DestinationDecision.Allowed, DestinationAddressRules.Evaluate(address, Networks("10.0.0.0/8")));
    }

    [Fact]
    public void Evaluate_Unlisted_IsNotListed()
    {
        Assert.Equal(DestinationDecision.NotListed, DestinationAddressRules.Evaluate(IPAddress.Parse("8.8.8.8"), Networks("1.1.1.0/24")));
        Assert.Equal(DestinationDecision.NotListed, DestinationAddressRules.Evaluate(IPAddress.Parse("8.8.8.8"), []));
    }

    [Fact]
    public void Evaluate_Multicast_IsNotUnicast() =>
        Assert.Equal(DestinationDecision.NotUnicast, DestinationAddressRules.Evaluate(IPAddress.Parse("224.0.0.1"), Networks("0.0.0.0/0")));

    [Fact]
    public void Evaluate_MappedIpv4_IsTreatedAsIpv4() =>
        Assert.Equal(DestinationDecision.Allowed,
            DestinationAddressRules.Evaluate(IPAddress.Parse("::ffff:10.0.0.5"), Networks("10.0.0.0/8")));

    [Fact]
    public void TryParseNetworks_RefusesMoreThan50AndBadCidr()
    {
        Assert.False(DestinationAddressRules.TryParseNetworks(Enumerable.Range(0, 51).Select(i => $"10.0.{i}.0/24"), out _, out var tooMany));
        Assert.NotNull(tooMany);
        Assert.False(DestinationAddressRules.TryParseNetworks(["10.0.0.0/33"], out _, out var bad));
        Assert.Contains("10.0.0.0/33", bad);
        Assert.True(DestinationAddressRules.TryParseNetworks(["10.0.0.5"], out var single, out _));
        Assert.Equal(32, single[0].PrefixLength);
    }
}
