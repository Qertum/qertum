using Qertum.Services;

namespace Qertum.Tests;

/// <summary>Text from requests or stored rows is shaped by <see cref="LogText"/> before it reaches a log line.</summary>
public sealed class LogTextTests
{
    [Theory]
    [InlineData("plain", "plain")]
    [InlineData("a\r\nb", "a b")]
    [InlineData("a\nfake INFO line", "a fake INFO line")]
    [InlineData("a\rb", "a b")]
    public void SingleLine_TurnsEveryLineBreakIntoASpace(string value, string expected) =>
        Assert.Equal(expected, LogText.SingleLine(value));

    [Fact]
    public void SingleLine_KeepsNull() => Assert.Null(LogText.SingleLine(null));

    [Theory]
    [InlineData("https://hooks.example.com/services/T000/B000/secret-token?x=1", "https://hooks.example.com")]
    [InlineData("http://receiver.internal:8443/path", "http://receiver.internal:8443")]
    public void UrlOrigin_KeepsOnlySchemeHostAndPort(string url, string expected) =>
        Assert.Equal(expected, LogText.UrlOrigin(url));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not a url")]
    [InlineData("/relative/path")]
    public void UrlOrigin_SaysSoForAnythingButAnAbsoluteUrl(string? url) =>
        Assert.Equal("(invalid URL)", LogText.UrlOrigin(url));
}
