using System.Net;
using Qertum.Services;
using Qertum.Services.Deployment.Sites;

namespace Qertum.Tests.Deployment;

public sealed class SiteMatcherTests
{
    private static readonly SitePlace Hq = new(new SiteRef(new SiteId(Guid.NewGuid()), "HQ"), 60.17, 24.94);
    private static readonly SitePlace Lab = new(new SiteRef(new SiteId(Guid.NewGuid()), "Lab"), 61.5, 23.8);

    private static SiteMatcher Matcher() => SiteMatcher.Create([
        (Hq, IPNetwork.Parse("10.0.0.0/8")),
        (Lab, IPNetwork.Parse("10.1.0.0/16")),
        (Hq, IPNetwork.Parse("fd00::/8")),
        (Lab, IPNetwork.Parse("fd00:1::/32"))
    ]);

    [Theory]
    [InlineData("10.2.3.4", "HQ")]
    [InlineData("10.1.3.4", "Lab")]
    [InlineData("::ffff:10.1.3.4", "Lab")]
    [InlineData("fd00:2::1", "HQ")]
    [InlineData("fd00:1::1", "Lab")]
    public void MostSpecificPrefixWins(string address, string site) =>
        Assert.Equal(site, Matcher().Match(IPAddress.Parse(address))?.Site.Name);

    [Theory]
    [InlineData("192.168.1.1")]
    [InlineData("2001:db8::1")]
    public void OutsideEveryRange_IsUnlocated(string address) =>
        Assert.Null(Matcher().Match(IPAddress.Parse(address)));

    [Fact]
    public void NoSites_MatchesNothing() =>
        Assert.Null(SiteMatcher.Create([]).Match(IPAddress.Parse("10.0.0.1")));
}
