using System.Net;
using System.Text;
using Bunit;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Services;
using Qertum.Web.Components.Pages;

namespace Qertum.Tests.Web;

public sealed class UpdateCheckWebTests : IAsyncDisposable
{
    private readonly List<BunitContext> contexts = [];

    public async ValueTask DisposeAsync()
    {
        foreach (var c in contexts) await c.DisposeAsync();
    }

    private sealed class Handler(string body) : HttpMessageHandler
    {
        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) =>
            new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    private IRenderedComponent<About> RenderAbout(string updateJson)
    {
        var context = new BunitContext();
        contexts.Add(context);
        var body = $$"""{"version":"1.2.0","commit":"abc","releaseNotes":null,"update":{{updateJson}}}""";
        context.Services.AddSingleton(_ =>
            new CertificateRequestsApiClient(new HttpClient(new Handler(body)) { BaseAddress = new Uri("http://api.test/") }));
        var page = context.Render<About>();
        page.WaitForAssertion(() => Assert.NotEmpty(page.FindAll("[data-test='update-state']")));
        return page;
    }

    [Theory]
    [InlineData("""{"state":"Disabled"}""", "Update check is off")]
    [InlineData("""{"state":"Development","latestVersion":"1.3.0"}""", "Development build: not compared with releases")]
    [InlineData("""{"state":"Unreachable","lastSuccessUtc":null}""", "Could not reach the release feed (last success: never)")]
    [InlineData("""{"state":"Unreachable","latestVersion":"1.2.0","lastSuccessUtc":"2026-12-07T10:00:00Z"}""", "Could not reach the release feed (last success: 2026-12-07 10:00 UTC)")]
    [InlineData("""{"state":"UpToDate","latestVersion":"1.2.0"}""", "Up to date (latest 1.2.0)")]
    [InlineData("""{"state":"UpdateAvailable","latestVersion":"1.3.0"}""", "Qertum 1.3.0 is available")]
    public void About_ShowsTheState(string updateJson, string expected) =>
        Assert.Contains(expected, RenderAbout(updateJson).Find("[data-test='update-state']").TextContent);

    [Fact]
    public void About_LinksTheRelease_WithNoOpener()
    {
        var page = RenderAbout("""{"state":"UpdateAvailable","latestVersion":"1.3.0","releaseUrl":"https://github.com/Qertum/qertum/releases/tag/1.3.0"}""");
        var link = page.Find("[data-test='update-state'] a");
        Assert.Equal("https://github.com/Qertum/qertum/releases/tag/1.3.0", link.GetAttribute("href"));
        Assert.Equal("noopener noreferrer", link.GetAttribute("rel"));
    }

    [Fact]
    public void About_HasNoLink_WithoutAReleaseUrl() =>
        Assert.Empty(RenderAbout("""{"state":"UpdateAvailable","latestVersion":"1.3.0"}""").FindAll("[data-test='update-state'] a"));

    private IRenderedComponent<Settings> RenderIssuance(BunitContext context)
    {
        contexts.Add(context);
        var cut = context.Render<Settings>();
        cut.WaitForAssertion(() => Assert.NotEmpty(cut.FindAll("#settings-tab-issuance")));
        cut.Find("#settings-tab-issuance").Click();
        return cut;
    }

    [Fact]
    public void Settings_ShowsTheStateAndWhatIsSent()
    {
        var cut = RenderIssuance(SettingsPageHarness.NewContext(admin: true, checkForUpdates: true));
        Assert.NotNull(cut.Find("#update-check option[value='on']").GetAttribute("selected"));
        var help = cut.Find("[data-test='update-check-help']").TextContent;
        Assert.Contains("GitHub", help);
        Assert.Contains("air-gapped", help);
    }

    [Fact]
    public void Settings_ANonAdmin_SeesItReadOnly() =>
        Assert.NotNull(RenderIssuance(SettingsPageHarness.NewContext(admin: false)).Find("#update-check").GetAttribute("disabled"));

    [Fact]
    public void Settings_TurningItOn_CallsItsOwnEndpoint()
    {
        var context = SettingsPageHarness.NewContext(admin: true);
        var cut = RenderIssuance(context);
        cut.Find("#update-check").Change("on");
        cut.WaitForAssertion(() => Assert.Contains("Update check is now on", cut.Markup));
        var put = context.Services.GetRequiredService<SettingsPageHarness.RequestLog>().Requests
            .Single(r => r.Path == "/v1/settings/update-check");
        Assert.Equal(HttpMethod.Put, put.Method);
        Assert.Contains("\"enabled\":true", put.Body);
    }
}
