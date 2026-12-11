using System.Net;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using Qertum.Cli.Commands;
using Qertum.Services;

namespace Qertum.Tests.Cli;

public sealed class CertAcknowledgeCommandTests
{
    private static readonly CertificateRequestId Id = new(Guid.Parse("3f2c9a1e-0000-0000-0000-000000000000"));
    private const string Fingerprint = "ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01";

    private sealed class Api(HttpStatusCode status) : HttpMessageHandler
    {
        public List<(string Method, string Path, string? Body)> Calls { get; } = [];

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls.Add((request.Method.Method, request.RequestUri!.PathAndQuery, request.Content?.ReadAsStringAsync(cancellationToken).GetAwaiter().GetResult()));
            return new HttpResponseMessage(status) { Content = new StringContent("", Encoding.UTF8, "application/json") };
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    private static async Task<(int Exit, string Out, string Err, Api Api)> RunAsync(HttpStatusCode status)
    {
        var api = new Api(status);
        var client = new CertificateRequestsApiClient(new HttpClient(api) { BaseAddress = new Uri("https://api.test/") }, new FakeTimeProvider());
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await CertAcknowledgeCommands.RunAsync(client, Id, Fingerprint, "www.contoso.local", "192.0.2.10", output, error,
            TestContext.Current.CancellationToken);
        return (exit, output.ToString(), error.ToString(), api);
    }

    [Fact]
    public async Task PostsTheReport_AndSaysItIsReported()
    {
        var (exit, output, _, api) = await RunAsync(HttpStatusCode.NoContent);

        Assert.Equal(0, exit);
        var call = Assert.Single(api.Calls);
        Assert.Equal("POST", call.Method);
        Assert.Equal($"/v1/certificate-requests/{Id}/acknowledgements", call.Path);
        Assert.Contains($"\"fingerprint\":\"{Fingerprint}\"", call.Body);
        Assert.Contains("\"name\":\"www.contoso.local\"", call.Body);
        Assert.Contains("\"address\":\"192.0.2.10\"", call.Body);
        Assert.Equal("Recorded: www.contoso.local at 192.0.2.10 (reported).", output.Trim());
    }

    [Fact]
    public async Task UnknownRequest_Exits1()
    {
        var (exit, _, error, _) = await RunAsync(HttpStatusCode.NotFound);

        Assert.Equal(1, exit);
        Assert.Contains("no certificate request", error);
    }
}
