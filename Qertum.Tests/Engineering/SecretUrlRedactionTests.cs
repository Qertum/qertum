using System.Diagnostics;
using Qertum.ServiceDefaults;

namespace Qertum.Tests.Engineering;

/// <summary>Outgoing request spans never carry a Slack incoming-webhook URL: its path is the credential.</summary>
public sealed class SecretUrlRedactionTests
{
    [Theory]
    [InlineData("https://hooks.slack.com/services/T0ABC/B0DEF/SECRETTOKEN", "https://hooks.slack.com/REDACTED")]
    [InlineData("https://HOOKS.SLACK.COM/services/T0ABC/B0DEF/SECRETTOKEN", "https://hooks.slack.com/REDACTED")]
    [InlineData("https://hooks.example.com/qertum?x=1", "https://hooks.example.com/qertum?x=1")]
    public void SlackPathsAreRedactedOthersKept(string url, string expected)
    {
        using var activity = new Activity("POST").SetTag("url.full", url);

        new SecretUrlRedactionProcessor().OnEnd(activity);

        Assert.Equal(expected, activity.GetTagItem("url.full"));
    }
}
