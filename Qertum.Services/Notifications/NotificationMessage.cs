using System.Text;
using System.Text.Json;

namespace Qertum.Services;

/// <summary>One label and value of a rendered notification.</summary>
public sealed record NotificationField(string Label, string Value);

/// <summary>A channel-neutral notification, rendered from the event body only; each channel formats it its own way.</summary>
/// <param name="Title">The event's title (<see cref="WebhookEventTitles"/>).</param>
/// <param name="Summary">The title and, where the family carries one, the resource name.</param>
/// <param name="Fields">The allowlisted <c>data</c> values of the body, in body order, empty ones left out.</param>
/// <param name="Detail">The body's <c>detail</c> note (for example the test-send marker).</param>
/// <param name="Actor">Who performed the action.</param>
/// <param name="Timestamp">When the event was raised (UTC).</param>
/// <param name="Link">The item in the Web UI, when a public Web URL is configured and the item has a page.</param>
public sealed record NotificationMessage(
    string Title,
    string Summary,
    IReadOnlyList<NotificationField> Fields,
    string? Detail,
    string? Actor,
    DateTime Timestamp,
    string? Link);

/// <summary>
/// Builds a <see cref="NotificationMessage"/> from a delivery's payload. It reads only the body keys the webhook
/// receiver also gets (<c>event</c>, <c>family</c>, <c>timestamp</c>, <c>performedBy</c>, <c>resourceId</c>,
/// <c>resourceName</c>, <c>detail</c>, <c>data</c>), never an entity, so the family allowlists hold on every channel.
/// </summary>
public static class NotificationMessageRenderer
{
    /// <summary>Renders a delivery payload; <paramref name="publicWebUrl"/> empty or null means no link.</summary>
    public static NotificationMessage Render(string payloadJson, string? publicWebUrl)
    {
        using var document = JsonDocument.Parse(payloadJson);
        var body = document.RootElement;

        var eventName = Text(body, "event") ?? string.Empty;
        var title = WebhookEventTitles.TitleOf(eventName);
        var resourceName = Text(body, "resourceName");
        var fields = new List<NotificationField>();
        if (body.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Object)
        {
            foreach (var field in data.EnumerateObject())
            {
                if (field.Value.ValueKind == JsonValueKind.String && field.Value.GetString() is { Length: > 0 } value)
                    fields.Add(new NotificationField(Label(field.Name), value));
            }
        }

        var timestamp = body.TryGetProperty("timestamp", out var at) && at.TryGetDateTime(out var parsed)
            ? DateTime.SpecifyKind(parsed, DateTimeKind.Utc)
            : default;

        return new NotificationMessage(
            title,
            resourceName is { Length: > 0 } ? $"{title}: {resourceName}" : title,
            fields,
            Text(body, "detail"),
            Text(body, "performedBy"),
            timestamp,
            Link(publicWebUrl, Text(body, "family"), Text(body, "resourceId")));
    }

    /// <summary>Only items with a page that takes their id; others get no link rather than a guess.</summary>
    private static string? Link(string? publicWebUrl, string? family, string? resourceId)
    {
        if (string.IsNullOrEmpty(publicWebUrl) || !Guid.TryParse(resourceId, out var id))
            return null;

        var path = family switch
        {
            nameof(WebhookEventFamily.CertificateRequest) or nameof(WebhookEventFamily.Notice) => $"certificate-requests/{id}",
            nameof(WebhookEventFamily.Policy) => $"policies/{id}",
            _ => null
        };
        return path is null ? null : $"{publicWebUrl.TrimEnd('/')}/{path}";
    }

    private static string? Text(JsonElement body, string name) =>
        body.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    /// <summary><c>daysLeft</c> → <c>Days left</c>.</summary>
    private static string Label(string key)
    {
        var label = new StringBuilder(key.Length + 4);
        foreach (var c in key)
        {
            if (char.IsUpper(c) && label.Length > 0)
                label.Append(' ').Append(char.ToLowerInvariant(c));
            else
                label.Append(label.Length == 0 ? char.ToUpperInvariant(c) : c);
        }

        return label.ToString();
    }
}
