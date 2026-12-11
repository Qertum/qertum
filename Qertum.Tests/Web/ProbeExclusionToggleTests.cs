using System.Net;
using System.Text;
using Bunit;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Services;
using Qertum.Web.Components.Shared;
using CertificateRequest = Qertum.Services.CertificateRequest;

namespace Qertum.Tests.Web;

public sealed class ProbeExclusionToggleTests : IAsyncDisposable
{
    private readonly BunitContext context = new();

    public ValueTask DisposeAsync() => context.DisposeAsync();

    private sealed class Api(Func<HttpRequestMessage, HttpResponseMessage> answer) : HttpMessageHandler
    {
        public List<(HttpMethod Method, string Path, string? Body)> Calls { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls.Add((request.Method, request.RequestUri!.AbsolutePath, request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken)));
            return answer(request);
        }
    }

    private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static string Report(bool excluded) =>
        $$"""{"probeable":{{(excluded ? "false" : "true")}},"notProbeableReason":{{(excluded ? "\"never probe is set\"" : "null")}},"excluded":{{(excluded ? "true" : "false")}},"probingEnabled":true,"notProbeableNames":[],"targets":[]}""";

    private IRenderedComponent<ProbeExclusionToggle> Render(Api api, bool excluded = false)
    {
        context.Services.AddSingleton(_ => new CertificateRequestsApiClient(new HttpClient(api) { BaseAddress = new Uri("http://api.test/") }));
        var request = new CertificateRequest { CommonName = "probe.contoso.local", RequestedBy = "alice", ProbeExcluded = excluded };
        return context.Render<ProbeExclusionToggle>(p => p.Add(c => c.Certificate, request));
    }

    [Fact]
    public void NeverProbeToggle_CallsItsEndpoint()
    {
        var api = new Api(_ => Json(HttpStatusCode.OK, Report(true)));
        var cut = Render(api);
        Assert.Null(cut.Find("#never-probe").GetAttribute("checked"));

        cut.Find("#never-probe").Change(true);

        cut.WaitForAssertion(() => Assert.NotNull(cut.Find("#never-probe").GetAttribute("checked")));
        var put = Assert.Single(api.Calls);
        Assert.Equal(HttpMethod.Put, put.Method);
        Assert.EndsWith("/probe-exclusion", put.Path);
        Assert.Contains("\"excluded\":true", put.Body);
    }

    [Fact]
    public void NeverProbeToggle_403ShowsWhoMayChange()
    {
        var api = new Api(_ => Json(HttpStatusCode.Forbidden, """{"status":403,"title":"Forbidden"}"""));
        var cut = Render(api);

        cut.Find("#never-probe").Change(true);

        cut.WaitForAssertion(() => Assert.Contains("Only the requester of this certificate or someone with certificates.manage",
            cut.Find("[data-test='never-probe-error']").TextContent));
        Assert.Null(cut.Find("#never-probe").GetAttribute("checked"));
    }
}
