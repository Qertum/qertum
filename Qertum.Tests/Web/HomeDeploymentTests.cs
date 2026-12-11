using System.Net;
using System.Text;
using Bunit;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Qertum.Services;
using Qertum.Web;

namespace Qertum.Tests.Web;

/// <summary>The dashboard's deployment figures: a Deployed step after Issued and the renewals not seen deployed.</summary>
public sealed class HomeDeploymentTests : IDisposable
{
    private readonly BunitContext context = new();

    public void Dispose() => context.Dispose();

    private sealed class SummaryApi(string summary) : HttpMessageHandler
    {
        private HttpResponseMessage Answer(HttpRequestMessage request) =>
            request.RequestUri!.AbsolutePath == "/v1/certificate-requests/summary"
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(summary, Encoding.UTF8, "application/json") }
                : new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Answer(request));

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) => Answer(request);
    }

    private IRenderedComponent<Qertum.Web.Components.Pages.Home> Render(int deployed, int unconfirmed)
    {
        context.JSInterop.Mode = JSRuntimeMode.Loose;
        context.Services.AddSingleton(TimeProvider.System);
        context.Services.AddSingleton(Options.Create(new TenantOptions()));
        context.Services.AddSingleton(_ => new CertificateRequestsApiClient(new HttpClient(new SummaryApi(
            $$"""{"totalCount":9,"issuedCount":7,"deployedCount":{{deployed}},"unconfirmedRenewalDeploymentCount":{{unconfirmed}},"recentRequests":[]}"""))
        { BaseAddress = new Uri("http://api.test/") }));
        var cut = context.Render<Qertum.Web.Components.Pages.Home>();
        cut.WaitForAssertion(() => Assert.NotEmpty(cut.FindAll(".lifecycle-pipeline")));
        return cut;
    }

    [Fact]
    public void DeployedStep_FollowsIssued_AndOpensTheMap()
    {
        var cut = Render(deployed: 4, unconfirmed: 0);

        var labels = cut.FindAll(".lifecycle-pipeline > .pipeline-step .pipeline-label").Select(l => l.TextContent.Trim()).ToList();
        Assert.Equal(["Total", "Pending", "Approved", "Issued", "Deployed"], labels);
        var step = cut.Find("[data-test='pipeline-deployed']");
        Assert.Equal("4", step.QuerySelector(".pipeline-value")!.TextContent.Trim());
        Assert.Empty(cut.FindAll("[data-test='unconfirmed-renewals']"));

        step.Click();
        Assert.EndsWith("/map", context.Services.GetRequiredService<Microsoft.AspNetCore.Components.NavigationManager>().Uri);
    }

    [Fact]
    public void UnconfirmedRenewals_AreShown_AndOpenTheNotices()
    {
        var cut = Render(deployed: 4, unconfirmed: 2);

        var link = cut.Find("[data-test='unconfirmed-renewals']");
        Assert.Contains("2 renewals not yet seen deployed", link.TextContent);
        Assert.Equal("notices", link.GetAttribute("href"));
    }

    [Fact]
    public void OneUnconfirmedRenewal_IsSingular()
    {
        var cut = Render(deployed: 1, unconfirmed: 1);
        Assert.Contains("1 renewal not yet seen deployed", cut.Find("[data-test='unconfirmed-renewals']").TextContent);
    }
}
