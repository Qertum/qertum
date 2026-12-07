using System.Net;
using System.Text;
using Bunit;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Services;
using Qertum.Web.Components.Pages;
using Qertum.Web.Components.Shared;

namespace Qertum.Tests.Web;

public sealed class AboutPageTests : IAsyncDisposable
{
    private readonly BunitContext context = new();
    public ValueTask DisposeAsync() => context.DisposeAsync();

    private sealed class Handler(HttpStatusCode status, string body) : HttpMessageHandler
    {
        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) =>
            new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    private sealed class TimeoutHandler : HttpMessageHandler
    {
        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new TaskCanceledException("Request timed out");
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromException<HttpResponseMessage>(new TaskCanceledException("Request timed out"));
    }

    private void Configure(HttpStatusCode status, string body) => context.Services.AddSingleton(_ =>
        new CertificateRequestsApiClient(new HttpClient(new Handler(status, body)) { BaseAddress = new Uri("http://api.test/") }));

    [Fact]
    public void ShowsNotesAsTextAndNeverExecutesHtml()
    {
        Configure(HttpStatusCode.OK, """{"version":"1.1.0","commit":"abc","releaseNotes":"<script>alert(1)</script>"}""");
        var page = context.Render<About>();
        page.WaitForAssertion(() => Assert.Contains("1.1.0", page.Markup));
        Assert.Empty(page.FindAll("script"));
        Assert.Contains("<script>alert(1)</script>", page.Find("pre").TextContent);
    }

    [Fact]
    public void ShowsAnUnavailableStateWhenApiFails()
    {
        Configure(HttpStatusCode.InternalServerError, "{}");
        var page = context.Render<About>();
        page.WaitForAssertion(() => Assert.Contains("Server version is unavailable", page.Markup));
    }

    [Fact]
    public void LinkShowsServerVersion()
    {
        Configure(HttpStatusCode.OK, """{"version":"1.1.0","commit":"abc","releaseNotes":null}""");
        var link = context.Render<ServerVersionLink>();
        link.WaitForAssertion(() => Assert.Contains("v1.1.0", link.Markup));
        Assert.Equal("about", link.Find("a").GetAttribute("href"));
    }

    [Fact]
    public void TimeoutShowsUnavailableInsteadOfBreakingThePage()
    {
        context.Services.AddSingleton(_ => new CertificateRequestsApiClient(
            new HttpClient(new TimeoutHandler()) { BaseAddress = new Uri("http://api.test/") }));
        var page = context.Render<About>();
        page.WaitForAssertion(() => Assert.Contains("Server version is unavailable", page.Markup));
        var link = context.Render<ServerVersionLink>();
        link.WaitForAssertion(() => Assert.Contains("Version unavailable", link.Markup));
    }

    [Fact]
    public void InvalidJsonShowsUnavailable()
    {
        Configure(HttpStatusCode.OK, "{invalid");
        var page = context.Render<About>();
        page.WaitForAssertion(() => Assert.Contains("Server version is unavailable", page.Markup));
        var link = context.Render<ServerVersionLink>();
        link.WaitForAssertion(() => Assert.Contains("Version unavailable", link.Markup));
    }
}
