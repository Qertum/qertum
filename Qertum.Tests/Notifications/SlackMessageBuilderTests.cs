using System.Text.Json.Nodes;
using Qertum.QueueConsumer;
using Qertum.Services;

namespace Qertum.Tests.Notifications;

/// <summary>
/// The Block Kit message: header, fields, detail, context, an optional button, and the plain <c>text</c> Slack uses
/// for notifications. Event values are escaped so they can never become mentions or links.
/// </summary>
public sealed class SlackMessageBuilderTests
{
    private static NotificationMessage Message(IReadOnlyList<NotificationField>? fields = null, string? link = null,
        string title = "Certificate issued", string? detail = "Test notification") =>
        new(title, $"{title}: web01", fields ?? [new("Common name", "web01.example.com"), new("Days left", "14")],
            detail, "alice", new DateTime(2026, 12, 8, 10, 30, 0, DateTimeKind.Utc), link);

    private static JsonArray Blocks(JsonObject message) => message["blocks"]!.AsArray();

    private static IEnumerable<JsonNode> OfType(JsonObject message, string type) =>
        Blocks(message).Where(b => (string?)b!["type"] == type)!;

    [Fact]
    public void Build_HasTextHeaderFieldsAndContext()
    {
        var message = SlackMessageBuilder.Build(Message());

        Assert.Equal("Certificate issued: web01", (string?)message["text"]);
        Assert.Equal("header", (string?)Blocks(message)[0]!["type"]);
        Assert.Equal("Certificate issued", (string?)Blocks(message)[0]!["text"]!["text"]);
        var fields = OfType(message, "section").First()["fields"]!.AsArray();
        Assert.Equal(2, fields.Count);
        Assert.Equal("*Common name*\nweb01.example.com", (string?)fields[0]!["text"]);
        var context = Assert.Single(OfType(message, "context"));
        var contextText = (string?)context["elements"]![0]!["text"];
        Assert.Contains("alice", contextText, StringComparison.Ordinal);
        Assert.Contains("2026-12-08 10:30 UTC", contextText, StringComparison.Ordinal);
        Assert.Contains(OfType(message, "section"), s => ((string?)s["text"]?["text"])?.Contains("Test notification") == true);
    }

    [Fact]
    public void Build_LinkAddsOneButton()
    {
        var message = SlackMessageBuilder.Build(Message(link: "https://ca.example.com/certificate-requests/1"));

        var button = Assert.Single(OfType(message, "actions"))["elements"]![0]!;
        Assert.Equal("button", (string?)button["type"]);
        Assert.Equal("Open in Qertum", (string?)button["text"]!["text"]);
        Assert.Equal("https://ca.example.com/certificate-requests/1", (string?)button["url"]);
    }

    [Fact]
    public void Build_NoLinkNoActions() => Assert.Empty(OfType(SlackMessageBuilder.Build(Message()), "actions"));

    [Fact]
    public void Build_EscapesMentionsLinksAndAmpersands()
    {
        var message = SlackMessageBuilder.Build(Message(
            fields: [new("Owner", "<!channel> <https://evil.example|click> a&b")],
            title: "<!here> title", detail: "<@U123> detail"));

        var json = message.ToJsonString();
        Assert.DoesNotContain("<!channel>", json, StringComparison.Ordinal);
        Assert.DoesNotContain("<https://evil", json, StringComparison.Ordinal);
        Assert.DoesNotContain("<@U123>", json, StringComparison.Ordinal);
        Assert.DoesNotContain("<!here>", json, StringComparison.Ordinal);
        Assert.Contains("&lt;!channel&gt; &lt;https://evil.example|click&gt; a&amp;b",
            (string?)OfType(message, "section").First()["fields"]![0]!["text"], StringComparison.Ordinal);
    }

    [Fact]
    public void Build_EveryMrkdwnTextIsVerbatimSoSlackParsesNoMentionsOrLinks()
    {
        var message = SlackMessageBuilder.Build(Message(
            fields: [new("Owner", "@channel https://evil.example #general")], link: "https://ca.example.com/x"));

        var mrkdwn = message.ToJsonString();
        var texts = System.Text.RegularExpressions.Regex.Matches(mrkdwn, "\"type\":\"mrkdwn\"").Count;
        Assert.True(texts > 0);
        Assert.Equal(texts, System.Text.RegularExpressions.Regex.Matches(mrkdwn, "\"type\":\"mrkdwn\",\"text\":\"[^\"]*\",\"verbatim\":true").Count
            + System.Text.RegularExpressions.Regex.Matches(mrkdwn, "\"type\":\"mrkdwn\",\"verbatim\":true").Count);
    }

    [Fact]
    public void Build_RespectsBlockKitLimits()
    {
        var many = Enumerable.Range(1, 25).Select(i => new NotificationField($"Field {i}", new string('x', 3000))).ToList();

        var message = SlackMessageBuilder.Build(Message(fields: many, title: new string('t', 200)));

        Assert.True(((string?)Blocks(message)[0]!["text"]!["text"])!.Length <= 150);
        var fieldSections = OfType(message, "section").Where(s => s["fields"] is not null).ToList();
        Assert.Equal(3, fieldSections.Count);
        Assert.All(fieldSections, s => Assert.True(s["fields"]!.AsArray().Count <= 10));
        Assert.All(fieldSections.SelectMany(s => s["fields"]!.AsArray()), f => Assert.True(((string?)f!["text"])!.Length <= 2000));
        Assert.True(Blocks(message).Count <= 50);
        Assert.True(((string?)message["text"])!.Length <= 3000);
    }
}
