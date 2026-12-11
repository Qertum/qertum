using System.Net;
using System.Text;
using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Services;
using Qertum.Web.Components.Pages;

namespace Qertum.Tests.Web;

public sealed class DeploymentMapPageTests : IAsyncDisposable
{
    private readonly BunitContext context = new();

    public ValueTask DisposeAsync() => context.DisposeAsync();

    private sealed class Api(Func<string, HttpResponseMessage> answer) : HttpMessageHandler
    {
        public List<string> Calls { get; } = [];

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.PathAndQuery;
            Calls.Add(path);
            return answer(path);
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    private const string TwoPoints = """
        {"points":[
          {"location":{"source":"Geolocation","name":"Helsinki","countryCode":"FI","city":"Helsinki","latitude":60.17,"longitude":24.94},
           "certificateCount":2,"state":"Stale","current":1,"stale":1,"unreachable":0,"observed":0,
           "certificates":[{"id":"22222222-2222-2222-2222-222222222222","commonName":"b.contoso.example","state":"Stale"},
                           {"id":"11111111-1111-1111-1111-111111111111","commonName":"a.contoso.example","state":"Current"}]},
          {"location":{"source":"Site","name":"Lab","countryCode":null,"city":null,"latitude":61.5,"longitude":23.8},
           "certificateCount":1,"state":"Observed","current":0,"stale":0,"unreachable":0,"observed":1,
           "certificates":[{"id":"11111111-1111-1111-1111-111111111111","commonName":"a.contoso.example","state":"Observed"}]}],
         "unlocatedCertificates":3,
         "geolocation":{"available":true,"source":"DB-IP Lite (city)","databaseBuildDateUtc":"2026-12-01T02:42:46Z",
           "attribution":"IP Geolocation by DB-IP (https://db-ip.com), licensed under CC BY 4.0.","licenseUrl":"https://creativecommons.org/licenses/by/4.0/"}}
        """;

    private static HttpResponseMessage Json(string body, HttpStatusCode status = HttpStatusCode.OK, string? correlationId = null)
    {
        var response = new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        if (correlationId is not null) response.Headers.TryAddWithoutValidation("X-Correlation-Id", correlationId);
        return response;
    }

    private (IRenderedComponent<DeploymentMapPage> Cut, Api Handler) Render(Func<string, HttpResponseMessage>? answer = null, string? at = null)
    {
        var handler = new Api(answer ?? (path => path.StartsWith("/v1/deployment-map", StringComparison.Ordinal) ? Json(TwoPoints) : Json("[]")));
        context.Services.AddSingleton(TimeProvider.System);
        context.Services.AddSingleton(_ => new CertificateRequestsApiClient(new HttpClient(handler) { BaseAddress = new Uri("http://api.test/") }));
        if (at is not null) context.Services.GetRequiredService<NavigationManager>().NavigateTo(at);
        return (context.Render<DeploymentMapPage>(), handler);
    }

    [Fact]
    public void DrawsTheBundledOutline_APointPerPlace_AndTheSameRowsInTheTable()
    {
        var (cut, _) = Render();

        cut.WaitForAssertion(() => Assert.Equal(2, cut.FindAll("[data-test='map-point']").Count));
        Assert.Equal("maps/world-110m.svg", cut.Find("svg.world-map image").GetAttribute("href"));
        var helsinki = cut.FindAll("[data-test='map-point']")[0];
        Assert.Contains("map-point-stale", helsinki.ClassName);
        Assert.Equal("569.3", helsinki.GetAttribute("cx")); // (24.94 + 180) / 360 * 1000
        Assert.Equal("82.9", helsinki.GetAttribute("cy"));  // (90 - 60.17) / 180 * 500
        Assert.Equal("0", helsinki.GetAttribute("tabindex"));
        Assert.Contains("Helsinki, FI: 2 certificates", helsinki.GetAttribute("aria-label"));

        var rows = cut.FindAll("[data-test='map-row']");
        Assert.Equal(2, rows.Count);
        Assert.Contains("Helsinki", rows[0].TextContent);
        Assert.Contains("Lab", rows[1].TextContent);
        Assert.Contains("site", rows[1].TextContent);
    }

    [Fact]
    public void ShowsTheAttribution_TheDatabaseDate_AndTheUnlocatedCount()
    {
        var (cut, _) = Render();

        cut.WaitForAssertion(() => Assert.Contains("IP Geolocation by DB-IP", cut.Find("[data-test='map-attribution']").TextContent));
        Assert.Contains("2026-12-01", cut.Find("[data-test='map-attribution']").TextContent);
        Assert.Contains("3 certificates", cut.Find("[data-test='map-unlocated']").TextContent);
        Assert.Contains("Natural Earth", cut.Find("[data-test='map-attribution']").TextContent);
    }

    [Fact]
    public void ChoosingAPoint_ListsItsCertificates_WithLinks()
    {
        var (cut, _) = Render();
        cut.WaitForAssertion(() => Assert.NotEmpty(cut.FindAll("[data-test='map-point']")));

        cut.FindAll("[data-test='map-point']")[0].Click();

        var items = cut.FindAll("[data-test='map-point-certificate']");
        Assert.Equal(2, items.Count);
        Assert.Equal("certificates/22222222-2222-2222-2222-222222222222", items[0].QuerySelector("a")!.GetAttribute("href"));
        Assert.Contains("Stale", items[0].TextContent);
    }

    [Fact]
    public void EnterOnAFocusedPoint_ChoosesItToo()
    {
        var (cut, _) = Render();
        cut.WaitForAssertion(() => Assert.NotEmpty(cut.FindAll("[data-test='map-point']")));

        cut.FindAll("[data-test='map-point']")[1].KeyDown(new Microsoft.AspNetCore.Components.Web.KeyboardEventArgs { Key = "Enter" });

        Assert.Contains("a.contoso.example", Assert.Single(cut.FindAll("[data-test='map-point-certificate']")).TextContent);
    }

    [Fact]
    public void TheStateFilter_IsSentToTheApi_FromTheQueryString()
    {
        var (cut, handler) = Render(at: "map?state=Stale&ownerTeam=Payments");

        cut.WaitForAssertion(() => Assert.Contains(handler.Calls, c => c.StartsWith("/v1/deployment-map", StringComparison.Ordinal)));
        var call = handler.Calls.First(c => c.StartsWith("/v1/deployment-map", StringComparison.Ordinal));
        Assert.Contains("state=Stale", call);
        Assert.Contains("ownerTeam=Payments", call);
    }

    [Fact]
    public void SortingByCertificates_ReversesTheTable()
    {
        var (cut, _) = Render();
        cut.WaitForAssertion(() => Assert.Equal(2, cut.FindAll("[data-test='map-row']").Count));

        cut.Find("[data-test='sort-count']").Click(); // already most first: a second click reverses
        Assert.Contains("Lab", cut.FindAll("[data-test='map-row']")[0].TextContent);
    }

    [Fact]
    public void AFailedLoad_ShowsTheCorrelationId()
    {
        var (cut, _) = Render(path => path.StartsWith("/v1/deployment-map", StringComparison.Ordinal)
            ? Json("""{"title":"boom","status":500,"detail":"An unexpected error occurred."}""", HttpStatusCode.InternalServerError, "corr-42")
            : Json("[]"));

        cut.WaitForAssertion(() => Assert.Contains("corr-42", cut.Find("[data-test='map-error']").TextContent));
    }
}
