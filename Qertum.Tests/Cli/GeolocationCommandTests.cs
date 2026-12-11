using System.Net;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using Qertum.Cli.Commands;
using Qertum.Services;

namespace Qertum.Tests.Cli;

public sealed class GeolocationCommandTests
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

    private static async Task<(int Exit, string Out, Api Api)> RunAsync(string body)
    {
        var api = new Api(body);
        var client = new CertificateRequestsApiClient(new HttpClient(api) { BaseAddress = new Uri("https://api.test/") }, new FakeTimeProvider());
        using var output = new StringWriter();
        var exit = await GeolocationCommands.RunShowAsync(client, json: false, output, TestContext.Current.CancellationToken);
        return (exit, output.ToString(), api);
    }

    [Fact]
    public async Task Available_PrintsTheBuildDateAndAttribution()
    {
        var (exit, output, api) = await RunAsync("""
            {"available":true,"source":"DB-IP Lite (city)","databaseBuildDateUtc":"2026-12-01T02:42:46Z",
             "attribution":"IP Geolocation by DB-IP (https://db-ip.com), licensed under CC BY 4.0.","licenseUrl":"https://creativecommons.org/licenses/by/4.0/"}
            """);

        Assert.Equal(0, exit);
        Assert.Equal("/v1/geolocation", Assert.Single(api.Calls));
        Assert.Contains("Geolocation: on", output);
        Assert.Contains("2026-12-01", output);
        Assert.Contains("IP Geolocation by DB-IP", output);
    }

    [Fact]
    public async Task Off_SaysSo()
    {
        var (exit, output, _) = await RunAsync("""
            {"available":false,"source":"DB-IP Lite (city)","databaseBuildDateUtc":null,"attribution":"x","licenseUrl":"y"}
            """);

        Assert.Equal(0, exit);
        Assert.Contains("Geolocation: off", output);
    }
}
