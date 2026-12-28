using System.Net;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using Qertum.Cli.Commands;
using Qertum.Services;

namespace Qertum.Tests.Cli;

public sealed class CertProbeCommandTests
{
    private static readonly CertificateRequestId Id = new(Guid.Parse("3f2c9a1e-0000-0000-0000-000000000000"));
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Api(HttpStatusCode status, string body) : HttpMessageHandler
    {
        public List<(HttpMethod Method, string Path, string? Body)> Calls { get; } = [];

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls.Add((request.Method, request.RequestUri!.PathAndQuery, request.Content?.ReadAsStringAsync(cancellationToken).GetAwaiter().GetResult()));
            return new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    private static (CertificateRequestsApiClient Client, Api Api) Setup(HttpStatusCode status, string body)
    {
        var api = new Api(status, body);
        return (new CertificateRequestsApiClient(new HttpClient(api) { BaseAddress = new Uri("https://api.test/") }, new FakeTimeProvider()),
            api);
    }

    private const string Report = """
        {"probeable":true,"notProbeableReason":null,"excluded":false,"probingEnabled":true,
         "notProbeableNames":[{"name":"*.apps.contoso.local","reason":"a wildcard name"}],
         "targets":[{"name":"www.contoso.local","address":"10.0.0.5","port":443,"state":"Stale","unreachableReason":null,
                     "servedFingerprint":"ab12","chainMatches":true,"servedByQertum":true,
                     "stateSinceUtc":"2026-12-02T00:00:00Z","lastCheckedUtc":"2026-12-03T08:30:00Z"}]}
        """;

    [Fact]
    public async Task Show_PrintsTargetsAndNotProbeableNames()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var (client, api) = Setup(HttpStatusCode.OK, Report);
        Assert.Equal(0, await CertProbeCommands.RunShowAsync(client, Id, false, output, error, Ct));
        Assert.Equal($"/v1/certificate-requests/{Id}/probes", Assert.Single(api.Calls).Path);
        var text = output.ToString();
        Assert.Contains(text.Split('\n'), l => l.Contains("www.contoso.local") && l.Contains("10.0.0.5") && l.Contains("443") && l.Contains("Stale") && l.Contains("2026-12-03 08:30"));
        Assert.Contains("Not probed: *.apps.contoso.local (a wildcard name)", text);
    }

    [Fact]
    public async Task Show_StillServedAfterItsEnd_Warns()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var (client, _) = Setup(HttpStatusCode.OK, Report.Replace("\"excluded\":false", "\"excluded\":false,\"stillServedAfterEnd\":true"));
        Assert.Equal(0, await CertProbeCommands.RunShowAsync(client, Id, false, output, error, Ct));
        Assert.Contains("WARNING: this certificate is revoked or expired and an endpoint still serves it", output.ToString());
    }

    [Fact]
    public async Task Show_NotProbeable_SaysWhy()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var (client, _) = Setup(HttpStatusCode.OK,
            """{"probeable":false,"notProbeableReason":"not a TLS server certificate","excluded":false,"probingEnabled":true,"notProbeableNames":[],"targets":[]}""");
        Assert.Equal(0, await CertProbeCommands.RunShowAsync(client, Id, false, output, error, Ct));
        Assert.Contains("Not probeable: not a TLS server certificate", output.ToString());
    }

    [Fact]
    public async Task History_PrintsChanges()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var (client, api) = Setup(HttpStatusCode.OK,
            """{"items":[{"name":"www.contoso.local","address":"10.0.0.5","port":443,"fromState":"Current","toState":"Stale","servedFingerprint":"ab","atUtc":"2026-12-02T00:00:00Z"}],"totalCount":1,"page":1,"pageSize":100}""");
        Assert.Equal(0, await CertProbeCommands.RunHistoryAsync(client, Id, 1, false, output, error, Ct));
        Assert.Equal($"/v1/certificate-requests/{Id}/probes/history?page=1", Assert.Single(api.Calls).Path);
        Assert.Contains(output.ToString().Split('\n'), l => l.Contains("Current") && l.Contains("Stale") && l.Contains("www.contoso.local"));
    }

    [Fact]
    public async Task Now_PostsAndSaysQueued()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var (client, api) = Setup(HttpStatusCode.Accepted, "{}");
        Assert.Equal(0, await CertProbeCommands.RunNowAsync(client, Id, output, error, Ct));
        var call = Assert.Single(api.Calls);
        Assert.Equal((HttpMethod.Post, $"/v1/certificate-requests/{Id}/probe"), (call.Method, call.Path));
        Assert.Contains("queued", output.ToString());
    }

    [Fact]
    public async Task Exclude_SendsTheFlag()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var (client, api) = Setup(HttpStatusCode.OK, """{"probeable":false,"notProbeableReason":"never probe is set","excluded":true,"probingEnabled":true,"notProbeableNames":[],"targets":[]}""");
        Assert.Equal(0, await CertProbeCommands.RunExcludeAsync(client, Id, true, output, error, Ct));
        var call = Assert.Single(api.Calls);
        Assert.Equal((HttpMethod.Put, $"/v1/certificate-requests/{Id}/probe-exclusion"), (call.Method, call.Path));
        Assert.Contains("\"excluded\":true", call.Body);
        Assert.Contains("Never probe: on", output.ToString());
    }
}
