namespace Qertum.Services;

/// <summary>The <c>Notifications</c> section: links in notifications and how long delivery history is kept.</summary>
public sealed class NotificationsOptions
{
    public const string SectionName = "Notifications";

    /// <summary>
    /// The public address of the Web UI, for links back to the item in a notification (absolute http or https).
    /// Empty: no links.
    /// </summary>
    public string PublicWebUrl { get; set; } = string.Empty;

    /// <summary>Finished deliveries (delivered or failed) older than this are deleted; 1 to 3650 days.</summary>
    public int DeliveryRetentionDays { get; set; } = 90;

    /// <summary>Empty, or an absolute http or https URL.</summary>
    public static bool IsValidPublicWebUrl(string value) =>
        value.Length == 0 ||
        (Uri.TryCreate(value, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp));
}
