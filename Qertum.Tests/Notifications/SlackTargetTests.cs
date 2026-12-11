using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Qertum.Services;
using Qertum.Tests.Policies;

namespace Qertum.Tests.Notifications;

/// <summary>
/// The Slack incoming-webhook URL is the credential: encrypted at rest, never serialized, shown only masked
/// (workspace and app ids visible so targets can be told apart, the token never).
/// </summary>
public sealed class SlackTargetTests
{
    private const string Url = "https://hooks.slack.com/services/T0ABC/B0DEF/xyz123token";

    [Fact]
    public void Mask_ShowsIdsHidesToken() =>
        Assert.Equal("hooks.slack.com/services/T0ABC/B0DEF/••••", SlackWebhookUrl.Mask(Url));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("https://example.com/services/T0ABC/B0DEF/x")]
    [InlineData("https://hooks.slack.com/triggers/T0ABC/B0DEF/x")]
    public void Mask_Unparseable_IsNull(string? url) => Assert.Null(SlackWebhookUrl.Mask(url));

    [Fact]
    public void TryParse_AcceptsAnIncomingWebhook()
    {
        Assert.True(SlackWebhookUrl.TryParse(Url, out var workspace, out var app));
        Assert.Equal("T0ABC", workspace);
        Assert.Equal("B0DEF", app);
    }

    [Theory]
    [InlineData("http://hooks.slack.com/services/T0ABC/B0DEF/x")]
    [InlineData("https://hooks.slack.com:8443/services/T0ABC/B0DEF/x")]
    [InlineData("https://hooks.slack.com/services/T0ABC/B0DEF/x?a=1")]
    [InlineData("https://hooks.slack.com/services/T0ABC/B0DEF/x#f")]
    [InlineData("https://hooks.slack.com/services/T0ABC/B0DEF")]
    [InlineData("https://hooks.slack.com/services/T0ABC//x")]
    [InlineData("https://hooks.slack.com/services/T0ABC/B0DEF/x/extra")]
    [InlineData("https://HOOKS.slack.com.evil.example/services/T0ABC/B0DEF/x")]
    [InlineData("https://user@hooks.slack.com/services/T0ABC/B0DEF/x")]
    [InlineData("https://hooks.slack.com/triggers/T0ABC/B0DEF/x")]
    [InlineData("https://hooks.slack.com/services/T0ABC/B0DEF/{commonName}")]
    [InlineData("https://hooks.slack.com/services/T0ABC/B0DEF/a%2Fb")]
    public void TryParse_RefusesAnythingElse(string url) => Assert.False(SlackWebhookUrl.TryParse(url, out _, out _));

    [Fact]
    public void TryParse_RefusesOverlongUrls() =>
        Assert.False(SlackWebhookUrl.TryParse(Url + new string('a', SlackWebhookUrl.MaxLength), out _, out _));

    [Fact]
    public async Task Url_IsEncryptedAtRest()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var harness = await PolicyTestDb.CreateAsync(ct);
        await NotificationSeed.SlackSubscriptionAsync(harness.Db, WebhookEventFamily.Issuer, Url, ct: ct);

        var raw = await harness.Db.Database.SqlQuery<string>($"SELECT SlackUrl AS Value FROM NotificationTargets").SingleAsync(ct);
        Assert.DoesNotContain("xyz123token", raw, StringComparison.Ordinal);
        Assert.StartsWith("CfDJ8", raw, StringComparison.Ordinal);

        harness.Db.ChangeTracker.Clear();
        var stored = await harness.Db.NotificationTargets.OfType<SlackTarget>().SingleAsync(ct);
        Assert.Equal(Url, stored.Url);
    }

    [Fact]
    public void Json_CarriesTheMaskNeverTheUrl()
    {
        NotificationTarget target = new SlackTarget { Url = Url };

        var json = JsonSerializer.Serialize(target, JsonSerializerOptions.Web);

        Assert.Contains("\"channel\":\"Slack\"", json, StringComparison.Ordinal);
        Assert.Contains("\"hasUrl\":true", json, StringComparison.Ordinal);
        Assert.Contains("\"maskedUrl\":\"hooks.slack.com/services/T0ABC/B0DEF/", json, StringComparison.Ordinal);
        Assert.DoesNotContain("xyz123token", json, StringComparison.Ordinal);
        Assert.DoesNotContain("\"url\"", json, StringComparison.Ordinal);
    }
}
