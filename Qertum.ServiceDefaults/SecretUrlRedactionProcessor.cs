using System.Diagnostics;
using OpenTelemetry;

namespace Qertum.ServiceDefaults;

/// <summary>
/// Keeps credentials that live in a URL path out of exported spans: an outgoing request to a Slack incoming webhook
/// (<c>hooks.slack.com</c>, whose path is the token) has its <c>url.full</c> replaced by the origin and
/// <c>/REDACTED</c>. HttpClient instrumentation redacts only query strings. Added to every host's tracing pipeline
/// before any exporter.
/// </summary>
public sealed class SecretUrlRedactionProcessor : BaseProcessor<Activity>
{
    private const string UrlTag = "url.full";
    private static readonly string[] SecretPathHosts = ["hooks.slack.com"];

    /// <inheritdoc />
    public override void OnEnd(Activity data)
    {
        if (data.GetTagItem(UrlTag) is not string url ||
            !Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            !SecretPathHosts.Contains(uri.IdnHost, StringComparer.OrdinalIgnoreCase))
            return;

        data.SetTag(UrlTag, $"{uri.Scheme}://{uri.IdnHost.ToLowerInvariant()}/REDACTED");
    }
}
