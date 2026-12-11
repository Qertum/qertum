namespace Qertum.Services;

/// <summary>
/// The one reading of a Slack incoming-webhook URL, <c>https://hooks.slack.com/services/{workspace}/{app}/{token}</c>,
/// shared by validation, the stored target's masked form and <c>qca</c>. The URL is the credential; the token is its
/// last segment and is never shown.
/// </summary>
public static class SlackWebhookUrl
{
    /// <summary>The longest URL accepted.</summary>
    public const int MaxLength = 500;

    /// <summary>The only host accepted.</summary>
    public const string Host = "hooks.slack.com";

    /// <summary>
    /// Whether <paramref name="url"/> is an incoming webhook: https, exactly <see cref="Host"/>, the default port, no
    /// user info, query or fragment, and exactly three segments after <c>/services/</c>, each letters and digits only
    /// (what Slack issues; it also keeps <c>{field}</c> placeholders and encoded characters out).
    /// </summary>
    public static bool TryParse(string? url, out string workspaceId, out string appId)
    {
        workspaceId = appId = string.Empty;
        if (string.IsNullOrEmpty(url) || url.Length > MaxLength
            || !Uri.TryCreate(url, UriKind.Absolute, out var uri)
            || uri.Scheme != Uri.UriSchemeHttps
            || !string.Equals(uri.Host, Host, StringComparison.OrdinalIgnoreCase)
            || !uri.IsDefaultPort
            || uri.UserInfo.Length != 0
            || uri.Query.Length != 0
            || uri.Fragment.Length != 0)
            return false;

        var segments = uri.AbsolutePath.Split('/');
        // "", "services", workspace, app, token
        if (segments.Length != 5 || segments[0].Length != 0 || segments[1] != "services"
            || !IsAlphanumeric(segments[2]) || !IsAlphanumeric(segments[3]) || !IsAlphanumeric(segments[4]))
            return false;

        workspaceId = segments[2];
        appId = segments[3];
        return true;
    }

    private static bool IsAlphanumeric(string segment) => segment.Length > 0 && segment.All(char.IsAsciiLetterOrDigit);

    /// <summary>The refusal for a URL that is not an incoming webhook (API and qca). Never echoes the URL.</summary>
    public const string RefusedMessage =
        "Use a Slack incoming-webhook URL: https://hooks.slack.com/services/<workspace>/<app>/<token>, without a port, query or fragment.";

    /// <summary>The refusal for a Workflow Builder webhook URL (API and qca).</summary>
    public const string WorkflowTriggerMessage =
        "Slack Workflow Builder webhooks (/triggers/) take other JSON and are not supported: use an incoming webhook, https://hooks.slack.com/services/….";

    /// <summary>The refusal for a new Slack target without a URL (API and qca).</summary>
    public const string MissingMessage = "A Slack target needs its incoming-webhook URL.";

    /// <summary>Whether <paramref name="url"/> is a Workflow Builder webhook (<c>/triggers/</c>), which takes other JSON.</summary>
    public static bool IsWorkflowTrigger(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && string.Equals(uri.Host, Host, StringComparison.OrdinalIgnoreCase)
        && uri.AbsolutePath.StartsWith("/triggers/", StringComparison.Ordinal);

    /// <summary><c>hooks.slack.com/services/{workspace}/{app}/••••</c>, or <see langword="null"/> when unparseable.</summary>
    public static string? Mask(string? url) =>
        TryParse(url, out var workspace, out var app) ? $"{Host}/services/{workspace}/{app}/••••" : null;
}
