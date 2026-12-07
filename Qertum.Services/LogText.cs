namespace Qertum.Services;

/// <summary>
/// Shapes text from requests or stored rows before it goes into a log line, so a value cannot start what looks like
/// another log entry and a URL does not carry a token into the log.
/// </summary>
public static class LogText
{
    /// <summary>Line breaks become spaces, so a value cannot start what looks like another log line.</summary>
    public static string? SingleLine(string? value) =>
        value?.Replace("\r\n", " ").Replace("\r", " ").Replace("\n", " ");

    /// <summary>
    /// The scheme, host and port of an absolute URL, on one line; <c>(invalid URL)</c> otherwise. A path or query can
    /// carry a token (many webhook receivers put one there), so it never reaches the log.
    /// </summary>
    public static string UrlOrigin(string? url) =>
        SingleLine(Uri.TryCreate(url, UriKind.Absolute, out var uri) && !uri.IsFile && uri.Host.Length > 0
            ? uri.GetLeftPart(UriPartial.Authority)
            : null)
        ?? "(invalid URL)";
}
