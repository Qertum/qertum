using Qertum.Services;

namespace Qertum.Tests.UpdateCheck;

public sealed class ReleaseVersionTests
{
    [Theory]
    [InlineData("1.2.0", 1, 2, 0, null)]
    [InlineData("v1.2.0", 1, 2, 0, null)]
    [InlineData("1.2.0-rc1", 1, 2, 0, "rc1")]
    [InlineData("10.0.3-beta.2", 10, 0, 3, "beta.2")]
    public void Parses(string text, int major, int minor, int patch, string? label)
    {
        Assert.True(ReleaseVersion.TryParse(text, out var version));
        Assert.Equal(new ReleaseVersion(major, minor, patch, label), version);
    }

    [Theory]
    [InlineData("1.2")]
    [InlineData("1.02.0")]
    [InlineData("01.2.0")]
    [InlineData("latest")]
    [InlineData("1.2.0+build")]
    [InlineData("1.2.0-")]
    [InlineData("1.2.0-rc_1")]
    [InlineData("1.2.0\n")]
    [InlineData("dev")]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("1.2.0-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    public void Refuses(string? text)
    {
        Assert.False(ReleaseVersion.TryParse(text, out var version));
        Assert.Null(version);
    }

    [Theory]
    [InlineData("1.2.0-rc1", "1.2.0")]
    [InlineData("1.2.0", "1.10.0")]
    [InlineData("1.2.0-alpha", "1.2.0-alpha.1")]
    [InlineData("1.2.0-alpha.1", "1.2.0-alpha.beta")]
    [InlineData("1.2.0-beta.2", "1.2.0-beta.11")]
    [InlineData("1.9.9", "2.0.0")]
    public void Orders(string lower, string higher)
    {
        Assert.True(ReleaseVersion.TryParse(lower, out var a));
        Assert.True(ReleaseVersion.TryParse(higher, out var b));
        Assert.True(a!.CompareTo(b) < 0);
        Assert.True(b!.CompareTo(a) > 0);
    }

    [Fact]
    public void CanonicalFormDropsTheV() =>
        Assert.Equal("1.2.0-rc1", ReleaseVersion.TryParse("v1.2.0-rc1", out var v) ? v!.ToString() : null);
}
