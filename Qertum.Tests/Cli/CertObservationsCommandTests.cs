using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Time.Testing;
using Qertum.Cli.Commands;
using Qertum.Services;

namespace Qertum.Tests.Cli;

public sealed class CertObservationsCommandTests
{
    private static readonly CertificateRequestId Id = new(Guid.Parse("3f2c9a1e-0000-0000-0000-000000000000"));

    private sealed class Api(HttpStatusCode status, string body) : HttpMessageHandler
    {
        public List<string> Calls { get; } = [];

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls.Add(request.RequestUri!.PathAndQuery);
            return new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    private const string Rows = """
        [{"source":"AcmeValidation","address":"203.0.113.9","identifier":"www.contoso.local","firstSeenUtc":"2026-12-01T00:00:00Z","lastSeenUtc":"2026-12-02T08:30:00Z","reported":false},
         {"source":"Retrieved","address":null,"identifier":null,"firstSeenUtc":"2026-11-30T00:00:00Z","lastSeenUtc":"2026-11-30T00:00:00Z","reported":false},
         {"source":"Acknowledgement","address":"192.0.2.10","identifier":"www.contoso.local","firstSeenUtc":"2026-11-29T00:00:00Z","lastSeenUtc":"2026-11-29T00:00:00Z","reported":true,"site":{"id":"5a5a5a5a-0000-0000-0000-000000000000","name":"HQ Helsinki"},
          "location":{"source":"Site","name":"HQ Helsinki","countryCode":null,"city":null,"latitude":60.17,"longitude":24.94}},
         {"source":"Probe","address":"95.216.3.4","identifier":"www.contoso.local","firstSeenUtc":"2026-11-28T00:00:00Z","lastSeenUtc":"2026-11-28T00:00:00Z","reported":false,"site":null,
          "location":{"source":"Geolocation","name":"Helsinki","countryCode":"FI","city":"Helsinki","latitude":60.17,"longitude":24.94}}]
        """;

    private static async Task<(int Exit, string Out, string Err, Api Api)> RunAsync(HttpStatusCode status, string body, bool json)
    {
        var api = new Api(status, body);
        var client = new CertificateRequestsApiClient(new HttpClient(api) { BaseAddress = new Uri("https://api.test/") }, new FakeTimeProvider());
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await CertObservationsCommands.RunAsync(client, Id, json, output, error, TestContext.Current.CancellationToken);
        return (exit, output.ToString(), error.ToString(), api);
    }

    [Fact]
    public async Task PrintsOneRowPerObservation_WithDashesForMissingValues()
    {
        var (exit, output, _, api) = await RunAsync(HttpStatusCode.OK, Rows, json: false);

        Assert.Equal(0, exit);
        Assert.Equal($"/v1/certificate-requests/{Id}/observations", Assert.Single(api.Calls));
        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Contains("Source", lines[0]);
        Assert.Contains("Last seen", lines[0]);
        Assert.Contains(lines, l => l.Contains("AcmeValidation") && l.Contains("203.0.113.9") && l.Contains("www.contoso.local") && l.Contains("2026-12-02 08:30"));
        Assert.Contains(lines, l => l.Contains("Retrieved") && l.Contains(" - "));
        Assert.Contains(lines, l => l.Contains("Acknowledgement (reported)") && l.Contains("192.0.2.10") && l.Contains("site HQ Helsinki"));
        Assert.Contains(lines, l => l.Contains("95.216.3.4") && l.Contains("Helsinki, FI"));
        Assert.Contains(lines, l => l.Contains("AcmeValidation") && l.Contains("unlocated"));
        Assert.Contains("Location", lines[0]);
        Assert.DoesNotContain(lines, l => l.Contains("AcmeValidation") && l.Contains("reported"));
    }

    [Fact]
    public async Task Json_PrintsTheList()
    {
        var (exit, output, _, _) = await RunAsync(HttpStatusCode.OK, Rows, json: true);

        Assert.Equal(0, exit);
        using var doc = JsonDocument.Parse(output);
        Assert.Equal(4, doc.RootElement.GetArrayLength());
        Assert.Equal("AcmeValidation", doc.RootElement[0].GetProperty("source").GetString());
    }

    [Fact]
    public async Task AnEmptyList_SaysSo()
    {
        var (exit, output, _, _) = await RunAsync(HttpStatusCode.OK, "[]", json: false);
        Assert.Equal(0, exit);
        Assert.Equal("No observations.", output.Trim());
    }

    [Fact]
    public async Task AnUnknownRequest_Exits1()
    {
        var (exit, _, error, _) = await RunAsync(HttpStatusCode.NotFound, "", json: false);
        Assert.Equal(1, exit);
        Assert.Contains("no certificate request", error);
    }
}
