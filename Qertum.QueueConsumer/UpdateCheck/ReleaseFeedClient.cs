using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Qertum.Services;

namespace Qertum.QueueConsumer.UpdateCheck;

/// <summary>Outcome of one feed read: a latest version (and its page), or a short error.</summary>
internal sealed record FeedResult(string? LatestVersion, string? ReleaseUrl, string? Error);

/// <summary>
/// Reads the release feed once. Sends only a generic User-Agent and the GitHub Accept header: no install
/// identifier, version or host name. Follows at most one redirect, and only to the same host over https.
/// Reads at most <see cref="MaxBodyBytes"/>, and the whole exchange (redirect and body included) within
/// <c>timeout</c> (default <see cref="DefaultTimeout"/>): <c>HttpClient.Timeout</c> stops at the headers, so a feed
/// that trickles its body would otherwise hold the job, and its concurrency key, open.
/// Never throws for a feed problem; only caller cancellation escapes.
/// </summary>
internal sealed class ReleaseFeedClient(HttpClient http, IOptions<UpdateCheckOptions> options, TimeSpan? timeout = null)
{
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(10);
    public const int MaxBodyBytes = 256 * 1024;
    public const string UserAgent = "Qertum-UpdateCheck";

    public async Task<FeedResult> FetchAsync(CancellationToken cancellationToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout ?? DefaultTimeout);
        try
        {
            return await FetchWithinAsync(deadline.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Fail("timed out");
        }
    }

    private async Task<FeedResult> FetchWithinAsync(CancellationToken cancellationToken)
    {
        var settings = options.Value;
        var feed = new Uri(settings.FeedUrl + (settings.FeedUrl.Contains('?') ? "&" : "?") + "per_page=20");
        try
        {
            using var first = await SendAsync(feed, cancellationToken);
            if (!IsRedirect(first.StatusCode)) return await ReadAsync(first, feed, settings, cancellationToken);

            if (first.Headers.Location is not { } location) return Fail("redirect refused");
            var target = location.IsAbsoluteUri ? location : new Uri(feed, location);
            if (target.Scheme != Uri.UriSchemeHttps || !string.Equals(target.Host, feed.Host, StringComparison.OrdinalIgnoreCase))
                return Fail("redirect refused");

            using var second = await SendAsync(target, cancellationToken);
            return IsRedirect(second.StatusCode) ? Fail("redirect refused") : await ReadAsync(second, feed, settings, cancellationToken);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or System.Security.Authentication.AuthenticationException)
        {
            return Fail("TLS or connection failure: " + ex.GetType().Name);
        }
    }

    private async Task<HttpResponseMessage> SendAsync(Uri uri, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Headers.UserAgent.Add(new ProductInfoHeaderValue(UserAgent, null));
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        return await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
    }

    private static bool IsRedirect(HttpStatusCode status) => (int)status is >= 300 and < 400;

    private static FeedResult Fail(string error) => new(null, null, error);

    private static async Task<FeedResult> ReadAsync(HttpResponseMessage response, Uri feed, UpdateCheckOptions settings, CancellationToken cancellationToken)
    {
        if (!response.IsSuccessStatusCode) return Fail($"HTTP {(int)response.StatusCode}");

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        var buffer = new byte[MaxBodyBytes + 1];
        var length = 0;
        int read;
        while (length < buffer.Length && (read = await stream.ReadAsync(buffer.AsMemory(length), cancellationToken)) > 0)
            length += read;
        if (length > MaxBodyBytes) return Fail("response too large");

        JsonDocument document;
        try { document = JsonDocument.Parse(buffer.AsMemory(0, length)); }
        catch (JsonException) { return Fail("not a release list"); }

        using (document)
        {
            if (document.RootElement.ValueKind != JsonValueKind.Array) return Fail("not a release list");

            ReleaseVersion? best = null;
            string? bestUrl = null;
            foreach (var release in document.RootElement.EnumerateArray())
            {
                if (release.ValueKind != JsonValueKind.Object) continue;
                if (Flag(release, "draft")) continue;
                if (Flag(release, "prerelease") && !settings.IncludePrereleases) continue;
                if (!release.TryGetProperty("tag_name", out var tag) || tag.ValueKind != JsonValueKind.String) continue;
                if (!ReleaseVersion.TryParse(tag.GetString(), out var version)) continue;
                if (best is not null && version!.CompareTo(best) <= 0) continue;
                best = version;
                bestUrl = release.TryGetProperty("html_url", out var url) && url.ValueKind == JsonValueKind.String
                    ? SafeUrl(url.GetString(), feed) : null;
            }
            return best is null ? Fail("no release found") : new FeedResult(best.ToString(), bestUrl, null);
        }
    }

    private static bool Flag(JsonElement release, string name) =>
        release.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.True;

    /// <summary>The release page only when it is https on github.com or on the feed's own host, and short enough to store.</summary>
    internal static string? SafeUrl(string? url, Uri feed) =>
        url is { Length: <= UpdateCheckStatus.MaxUrlLength }
        && Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && uri.Scheme == Uri.UriSchemeHttps
        && (string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase)
            || string.Equals(uri.Host, feed.Host, StringComparison.OrdinalIgnoreCase))
            ? url : null;
}
