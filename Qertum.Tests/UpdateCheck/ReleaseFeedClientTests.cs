using System.Net;
using System.Text;
using Microsoft.Extensions.Options;
using Qertum.QueueConsumer.UpdateCheck;

namespace Qertum.Tests.UpdateCheck;

public sealed class ReleaseFeedClientTests : IDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Feed = "https://api.github.com/repos/Qertum/qertum/releases";
    private readonly List<IDisposable> owned = [];

    public void Dispose() { foreach (var o in owned) o.Dispose(); }

    internal sealed class Stub(Func<HttpRequestMessage, HttpResponseMessage> answer) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];
        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return answer(request);
        }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    internal static HttpResponseMessage Json(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    internal static string Release(string tag, bool prerelease = false, bool draft = false, string? url = null) =>
        $$"""{"tag_name":"{{tag}}","prerelease":{{(prerelease ? "true" : "false")}},"draft":{{(draft ? "true" : "false")}},"html_url":"{{url ?? "https://github.com/Qertum/qertum/releases/tag/" + tag}}"}""";

    private (ReleaseFeedClient Client, Stub Stub) Make(Func<HttpRequestMessage, HttpResponseMessage> answer, bool prereleases = false)
    {
        var stub = new Stub(answer);
        var http = new HttpClient(stub);
        owned.Add(http);
        return (new ReleaseFeedClient(http, Options.Create(new UpdateCheckOptions { FeedUrl = Feed, IncludePrereleases = prereleases })), stub);
    }

    private Task<FeedResult> FetchAsync(string body, bool prereleases = false) =>
        Make(_ => Json(body), prereleases).Client.FetchAsync(Ct);

    [Fact]
    public async Task PicksTheHighestVersion()
    {
        var result = await FetchAsync($"[{Release("1.1.0")},{Release("1.10.0")},{Release("v1.2.0")}]");
        Assert.Equal(new FeedResult("1.10.0", "https://github.com/Qertum/qertum/releases/tag/1.10.0", null), result);
    }

    [Fact]
    public async Task SkipsPrereleasesByDefault_TakesThemWithTheOption()
    {
        var body = $"[{Release("1.2.0")},{Release("1.3.0-rc1", prerelease: true)}]";
        Assert.Equal("1.2.0", (await FetchAsync(body)).LatestVersion);
        Assert.Equal("1.3.0-rc1", (await FetchAsync(body, prereleases: true)).LatestVersion);
    }

    [Fact]
    public async Task SkipsDraftsAndUnparseableTags()
    {
        var result = await FetchAsync($"[{Release("9.0.0", draft: true)},{Release("latest")},{Release("1.02.0")},{Release("1.1.0")}]");
        Assert.Equal("1.1.0", result.LatestVersion);
    }

    [Theory]
    [InlineData("[]", "no release found")]
    [InlineData("""{"message":"Not Found"}""", "not a release list")]
    [InlineData("<html>hello</html>", "not a release list")]
    public async Task UnusableBodies_AreErrors(string body, string error)
    {
        var result = await FetchAsync(body);
        Assert.Equal(error, result.Error);
        Assert.Null(result.LatestVersion);
    }

    [Fact]
    public async Task ATooLargeBody_IsRefused()
    {
        var body = "[" + string.Join(",", Enumerable.Repeat(Release("1.1.0"), 3000)) + "]";
        Assert.True(body.Length > 256 * 1024);
        Assert.Equal("response too large", (await FetchAsync(body)).Error);
    }

    [Fact]
    public async Task AServerError_IsAnError() =>
        Assert.Equal("HTTP 503", (await Make(_ => Json("", HttpStatusCode.ServiceUnavailable)).Client.FetchAsync(Ct)).Error);

    [Theory]
    [InlineData("https://evil.example/releases")]
    [InlineData("http://api.github.com/repos/Qertum/qertum/releases")]
    public async Task ARedirectElsewhere_IsRefused(string location)
    {
        var (client, stub) = Make(_ => new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = new Uri(location) } });
        Assert.Equal("redirect refused", (await client.FetchAsync(Ct)).Error);
        Assert.Single(stub.Requests);
    }

    [Fact]
    public async Task ASameHostHttpsRedirect_IsFollowedOnce()
    {
        var (client, stub) = Make(r => r.RequestUri!.AbsolutePath.Contains("moved")
            ? Json($"[{Release("1.4.0")}]")
            : new HttpResponseMessage(HttpStatusCode.MovedPermanently) { Headers = { Location = new Uri("https://api.github.com/repos/Qertum/moved/releases") } });
        Assert.Equal("1.4.0", (await client.FetchAsync(Ct)).LatestVersion);
        Assert.Equal(2, stub.Requests.Count);
    }

    [Fact]
    public async Task ASecondRedirect_IsRefused()
    {
        var (client, stub) = Make(_ => new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = new Uri("https://api.github.com/again") } });
        Assert.Equal("redirect refused", (await client.FetchAsync(Ct)).Error);
        Assert.Equal(2, stub.Requests.Count);
    }

    [Theory]
    [InlineData("https://evil.example/releases/1.4.0")]
    [InlineData("http://github.com/Qertum/qertum/releases/tag/1.4.0")]
    [InlineData("javascript:alert(1)")]
    public async Task AReleaseUrlOffGitHub_IsDropped(string url)
    {
        var result = await FetchAsync($"[{Release("1.4.0", url: url)}]");
        Assert.Equal("1.4.0", result.LatestVersion);
        Assert.Null(result.ReleaseUrl);
    }

    [Fact]
    public async Task SendsOnlyTheGenericHeaders_AndAsksForTwentyReleases()
    {
        var (client, stub) = Make(_ => Json($"[{Release("1.4.0")}]"));
        await client.FetchAsync(Ct);
        var request = Assert.Single(stub.Requests);
        Assert.Equal(Feed + "?per_page=20", request.RequestUri!.ToString());
        Assert.Equal("Qertum-UpdateCheck", request.Headers.UserAgent.ToString());
        Assert.Equal("application/vnd.github+json", request.Headers.Accept.ToString());
        Assert.Equal(["Accept", "User-Agent"], request.Headers.Select(h => h.Key).Order().ToArray());
    }

    [Fact]
    public async Task AConnectionFailure_NamesOnlyTheExceptionType()
    {
        var (client, _) = Make(_ => throw new HttpRequestException("secret detail 10.0.0.5"));
        var error = (await client.FetchAsync(Ct)).Error!;
        Assert.Equal("TLS or connection failure: HttpRequestException", error);
    }

    private sealed class NeverEndingStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return 0;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Fact]
    public async Task ABodyThatNeverEnds_TimesOut()
    {
        var stub = new Stub(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new NeverEndingStream()) });
        var http = new HttpClient(stub);
        owned.Add(http);
        var client = new ReleaseFeedClient(http, Options.Create(new UpdateCheckOptions()), TimeSpan.FromMilliseconds(200));
        var watch = System.Diagnostics.Stopwatch.StartNew();
        Assert.Equal("timed out", (await client.FetchAsync(Ct)).Error);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task ATimeout_IsAnError()
    {
        var (client, _) = Make(_ => throw new TaskCanceledException("timeout"));
        Assert.Equal("timed out", (await client.FetchAsync(Ct)).Error);
    }
}
