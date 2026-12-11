using System.Net;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using Qertum.Cli.Commands;
using Qertum.Services;

namespace Qertum.Tests.Cli;

public sealed class MapCommandTests
{
    private sealed class Api(string body) : HttpMessageHandler
    {
        public List<string> Calls { get; } = [];

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls.Add(request.RequestUri!.PathAndQuery);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    private const string Body = """
        {"points":[{"location":{"source":"Geolocation","name":"Helsinki","countryCode":"FI","city":"Helsinki","latitude":60.17,"longitude":24.94},
           "certificateCount":2,"state":"Stale","current":1,"stale":1,"unreachable":0,"observed":0,"certificates":[]},
          {"location":{"source":"Site","name":"Lab","countryCode":null,"city":null,"latitude":61.5,"longitude":23.8},
           "certificateCount":1,"state":"Observed","current":0,"stale":0,"unreachable":0,"observed":1,"certificates":[]}],
         "unlocatedCertificates":3,
         "geolocation":{"available":true,"source":"DB-IP Lite (city)","databaseBuildDateUtc":null,"attribution":"IP Geolocation by DB-IP","licenseUrl":"x"}}
        """;

    private static async Task<(int Exit, string Out, Api Api)> RunAsync(DeploymentMapState? state = null, string? team = null, bool json = false)
    {
        var api = new Api(Body);
        var client = new CertificateRequestsApiClient(new HttpClient(api) { BaseAddress = new Uri("https://api.test/") }, new FakeTimeProvider());
        using var output = new StringWriter();
        var exit = await MapCommands.RunListAsync(client, null, null, team, state, json, output, TestContext.Current.CancellationToken);
        return (exit, output.ToString(), api);
    }

    [Fact]
    public async Task List_PrintsARowPerPlace_TheUnlocatedCount_AndTheAttribution()
    {
        var (exit, output, api) = await RunAsync();

        Assert.Equal(0, exit);
        Assert.Equal("/v1/deployment-map", Assert.Single(api.Calls));
        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Contains("Place", lines[0]);
        Assert.Contains(lines, l => l.StartsWith("Helsinki, FI", StringComparison.Ordinal) && l.Contains("geolocation") && l.TrimEnd().EndsWith("stale", StringComparison.Ordinal));
        Assert.Contains(lines, l => l.StartsWith("Lab", StringComparison.Ordinal) && l.Contains("site") && l.TrimEnd().EndsWith("observed", StringComparison.Ordinal));
        Assert.Contains("3 certificates were seen only", output);
        Assert.Contains("IP Geolocation by DB-IP", output);
    }

    [Fact]
    public async Task Filters_AreSentAsQueryParameters()
    {
        var (_, _, api) = await RunAsync(DeploymentMapState.Stale, "Payments Team");

        Assert.Equal("/v1/deployment-map?ownerTeam=Payments%20Team&state=Stale", Assert.Single(api.Calls));
    }

    [Fact]
    public async Task Json_PrintsTheMap()
    {
        var (_, output, _) = await RunAsync(json: true);

        Assert.Contains("\"unlocatedCertificates\": 3", output);
    }
}
