using System.Net;
using Qertum.Cli.Commands;
using Qertum.Services;

namespace Qertum.Tests.Cli;

/// <summary><c>qca cert download-cert</c> fetches pem, crt, cer and p7b from the server route, which counts the retrieval.</summary>
public sealed class DownloadCertRouteTests
{
    private sealed class Stub(HttpStatusCode status) : HttpMessageHandler
    {
        public List<string> Calls { get; } = [];

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls.Add(request.RequestUri!.PathAndQuery);
            return new HttpResponseMessage(status) { Content = new ByteArrayContent([1, 2, 3]) };
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    [Theory]
    [InlineData("pem", false, "format=pem&chain=false&pqc=false")]
    [InlineData("crt", false, "format=crt&chain=false&pqc=false")]
    [InlineData("cer", false, "format=cer&chain=false&pqc=false")]
    [InlineData("p7b", true, "format=p7b&chain=false&pqc=true")]
    public async Task EachCertificateFormat_UsesTheServerRoute(string format, bool pqc, string query)
    {
        var id = new CertificateRequestId(Guid.NewGuid());
        var stub = new Stub(HttpStatusCode.OK);
        var client = new CertificateRequestsApiClient(new HttpClient(stub) { BaseAddress = new Uri("http://api.test/") });

        var bytes = await CertCommands.FetchCertificateBytesAsync(client, id, format, pqc, TestContext.Current.CancellationToken);

        Assert.Equal([1, 2, 3], bytes);
        Assert.Equal($"/v1/certificate-requests/{id}/certificate?{query}", Assert.Single(stub.Calls));
    }

    [Fact]
    public async Task ANotFoundAnswer_IsNull()
    {
        var client = new CertificateRequestsApiClient(new HttpClient(new Stub(HttpStatusCode.NotFound)) { BaseAddress = new Uri("http://api.test/") });
        Assert.Null(await CertCommands.FetchCertificateBytesAsync(client, new CertificateRequestId(Guid.NewGuid()), "pem", false,
            TestContext.Current.CancellationToken));
    }
}
