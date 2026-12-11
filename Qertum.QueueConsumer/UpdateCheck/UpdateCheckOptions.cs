namespace Qertum.QueueConsumer.UpdateCheck;

/// <summary>
/// The release feed the optional update check reads. Whether the check runs at all is the admin switch
/// <c>CaSettings.CheckForUpdates</c>; these keys only say where and how often.
/// </summary>
internal sealed class UpdateCheckOptions
{
    public const string SectionName = "UpdateCheck";

    /// <summary>GitHub-style releases list (JSON array of releases). Absolute https.</summary>
    public string FeedUrl { get; set; } = "https://api.github.com/repos/Qertum/qertum/releases";

    /// <summary>Hours between checks, 1–168.</summary>
    public int IntervalHours { get; set; } = 24;

    /// <summary>When true, prereleases count as newer releases.</summary>
    public bool IncludePrereleases { get; set; }

    /// <summary>Why the options are unusable, or null when they are fine.</summary>
    public static string? Problem(UpdateCheckOptions options)
    {
        if (!Uri.TryCreate(options.FeedUrl, UriKind.Absolute, out var feed) || feed.Scheme != Uri.UriSchemeHttps)
            return "UpdateCheck:FeedUrl must be an absolute https URL.";
        if (options.IntervalHours is < 1 or > 168)
            return "UpdateCheck:IntervalHours must be between 1 and 168.";
        return null;
    }
}
