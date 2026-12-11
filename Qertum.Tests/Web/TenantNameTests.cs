using System.Net;
using Bunit;
using Qertum.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Qertum.Web;
using Qertum.Web.Components.Dashboard;

namespace Qertum.Tests.Web;

public sealed class TenantNameTests : IAsyncDisposable
{
    private readonly List<BunitContext> contexts = [];

    public async ValueTask DisposeAsync()
    {
        foreach (var c in contexts) await c.DisposeAsync();
    }

    private IRenderedComponent<TenantName> Render(string name, string link)
    {
        var context = new BunitContext();
        contexts.Add(context);
        context.Services.AddSingleton(Options.Create(new TenantOptions { Name = name, Link = link }));
        return context.Render<TenantName>();
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("   ", "")]
    [InlineData("", "https://portal.example/t/acme")]
    public void Unset_RendersNothingAtAll(string name, string link) =>
        Assert.Equal("", Render(name, link).Markup.Trim());

    [Fact]
    public void NameOnly_IsPlainText()
    {
        var cut = Render("  Acme Oy  ", "");
        Assert.Equal("Acme Oy", cut.Find("[data-test='tenant-name'] .tenant-name-value").TextContent.Trim());
        Assert.Empty(cut.FindAll("a"));
    }

    [Fact]
    public void NameAndLink_LinkSafely()
    {
        var link = Render("Acme Oy", "https://portal.example/t/acme").Find("[data-test='tenant-name'] a");
        Assert.Equal("https://portal.example/t/acme", link.GetAttribute("href"));
        Assert.Equal("_blank", link.GetAttribute("target"));
        Assert.Equal("noopener noreferrer", link.GetAttribute("rel"));
        Assert.Contains("Acme Oy", link.TextContent);
    }

    [Fact]
    public void Markup_IsShownAsText()
    {
        var cut = Render("<script>x</script>", "");
        Assert.Empty(cut.FindAll("script"));
        Assert.Contains("<script>x</script>", cut.Find("[data-test='tenant-name']").TextContent);
    }

    private sealed class FailingApi : HttpMessageHandler
    {
        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) =>
            new(HttpStatusCode.ServiceUnavailable);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    [Fact]
    public void Dashboard_WithoutATenantAndBeforeData_AddsNothingToTheHeader()
    {
        var context = new BunitContext();
        contexts.Add(context);
        context.JSInterop.Mode = JSRuntimeMode.Loose;
        context.Services.AddSingleton(TimeProvider.System);
        context.Services.AddSingleton(Options.Create(new TenantOptions()));
        context.Services.AddSingleton(_ => new CertificateRequestsApiClient(
            new HttpClient(new FailingApi()) { BaseAddress = new Uri("http://api.test/") }));

        var cut = context.Render<Qertum.Web.Components.Pages.Home>();

        cut.WaitForAssertion(() => Assert.NotEmpty(cut.FindAll(".alert-danger")));
        Assert.Empty(cut.FindAll(".dashboard-header-meta"));
        Assert.Empty(cut.FindAll("[data-test='tenant-name']"));
    }

    [Theory]
    [InlineData("name", "")]
    [InlineData("bell\u0007", "")]
    [InlineData("Acme", "javascript:alert(1)")]
    [InlineData("Acme", "/relative")]
    [InlineData("Acme", "ftp://example.org")]
    [InlineData("Acme", "data:text/html,hi")]
    [InlineData("Acme", "longlink")]
    public void Options_RefuseBadValues(string name, string link)
    {
        if (name == "name") name = new string('a', 101);
        if (link == "longlink") link = "https://portal.example/" + new string('a', 480);
        Assert.NotNull(TenantOptions.Problem(new TenantOptions { Name = name, Link = link }));
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("Acme Oy", "")]
    [InlineData("Acme Oy", "https://portal.example/t/acme")]
    [InlineData("", "https://portal.example/t/acme")]
    public void Options_AcceptGoodValues(string name, string link) =>
        Assert.Null(TenantOptions.Problem(new TenantOptions { Name = name, Link = link }));
}
