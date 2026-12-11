using System.Globalization;
using System.Text.Json.Nodes;
using Qertum.Services;

namespace Qertum.QueueConsumer;

/// <summary>
/// Turns a rendered notification into a Slack Block Kit message: a header with the title, the fields (ten per
/// section), the detail, a context line with actor and time, and an "Open in Qertum" button when the message has a
/// link. <c>text</c> carries the summary, which Slack shows in notifications and where blocks cannot render.
/// </summary>
/// <remarks>
/// Every value comes from an event and is escaped for Slack's mrkdwn (<c>&amp;</c>, <c>&lt;</c>, <c>&gt;</c>), so a
/// certificate name or note can never become an <c>@channel</c> mention or a link. Lengths stay inside Block Kit's
/// limits: header 150, field 2000, text 3000, 50 blocks.
/// </remarks>
internal static class SlackMessageBuilder
{
    private const int HeaderMax = 150;
    private const int FieldMax = 2000;
    private const int TextMax = 3000;
    private const int FieldsPerSection = 10;
    private const int MaxBlocks = 50;

    public static JsonObject Build(NotificationMessage message)
    {
        var blocks = new JsonArray
        {
            new JsonObject
            {
                ["type"] = "header",
                ["text"] = new JsonObject { ["type"] = "plain_text", ["text"] = Truncate(message.Title, HeaderMax), ["emoji"] = false }
            }
        };

        foreach (var chunk in message.Fields.Chunk(FieldsPerSection))
        {
            var fields = new JsonArray();
            foreach (var field in chunk)
                fields.Add(Mrkdwn(Truncate($"*{Escape(field.Label)}*\n{Escape(field.Value)}", FieldMax)));
            blocks.Add(new JsonObject { ["type"] = "section", ["fields"] = fields });
        }

        if (!string.IsNullOrWhiteSpace(message.Detail))
            blocks.Add(new JsonObject { ["type"] = "section", ["text"] = Mrkdwn(Truncate(Escape(message.Detail), TextMax)) });

        var when = message.Timestamp.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
        var context = string.IsNullOrWhiteSpace(message.Actor) ? when : $"{Escape(message.Actor)} · {when}";
        blocks.Add(new JsonObject { ["type"] = "context", ["elements"] = new JsonArray { Mrkdwn(Truncate(context, TextMax)) } });

        if (!string.IsNullOrEmpty(message.Link))
        {
            blocks.Add(new JsonObject
            {
                ["type"] = "actions",
                ["elements"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["type"] = "button",
                        ["text"] = new JsonObject { ["type"] = "plain_text", ["text"] = "Open in Qertum" },
                        ["url"] = message.Link
                    }
                }
            });
        }

        // The field sections are the only part that grows with the event; keep the context and button.
        while (blocks.Count > MaxBlocks)
            blocks.RemoveAt(blocks.Count - (string.IsNullOrEmpty(message.Link) ? 2 : 3));

        return new JsonObject { ["text"] = Truncate(Escape(message.Summary), TextMax), ["blocks"] = blocks };
    }

    // verbatim: Slack would otherwise turn a bare @channel, #channel or URL in an event value into a mention or link.
    private static JsonObject Mrkdwn(string text) => new() { ["type"] = "mrkdwn", ["text"] = text, ["verbatim"] = true };

    /// <summary>Slack's three control characters in mrkdwn and <c>text</c>.</summary>
    internal static string Escape(string value) =>
        value.Replace("&", "&amp;", StringComparison.Ordinal)
            .Replace("<", "&lt;", StringComparison.Ordinal)
            .Replace(">", "&gt;", StringComparison.Ordinal);

    private static string Truncate(string value, int max) => value.Length <= max ? value : value[..(max - 1)] + "…";
}
