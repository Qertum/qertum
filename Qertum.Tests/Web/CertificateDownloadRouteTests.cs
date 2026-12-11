using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Bunit;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Services;
using Qertum.Web.Components.Pages;
using CertificateRequest = Qertum.Services.CertificateRequest;

namespace Qertum.Tests.Web;

/// <summary>The detail page downloads through the server route, so each download is counted as a retrieval.</summary>
public sealed class CertificateDownloadRouteTests : IAsyncDisposable
{
    private readonly BunitContext context = new();

    public ValueTask DisposeAsync() => context.DisposeAsync();

    private sealed class Stub(CertificateRequest request) : HttpMessageHandler
    {
        public List<string> Calls { get; } = [];

        protected override HttpResponseMessage Send(HttpRequestMessage message, CancellationToken cancellationToken)
        {
            var path = message.RequestUri!.PathAndQuery;
            lock (Calls) Calls.Add(path);
            if (message.RequestUri.AbsolutePath == $"/v1/certificate-requests/{request.Id}")
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(JsonSerializer.Serialize(request, JsonSerializerOptions.Web), Encoding.UTF8, "application/json")
                };
            if (message.RequestUri.AbsolutePath == $"/v1/certificate-requests/{request.Id}/certificate")
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent("bytes"u8.ToArray()) };
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage message, CancellationToken cancellationToken) =>
            Task.FromResult(Send(message, cancellationToken));
    }

    private static CertificateRequest Issued()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=dl.contoso.local", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90));
        return new CertificateRequest
        {
            Id = Guid.NewGuid(), CommonName = "dl.contoso.local", Type = "WebServer", Status = CertificateRequestStatus.Issued,
            KeyAlgorithm = CertificateKeyAlgorithm.EcdsaP256, CertificatePem = certificate.ExportCertificatePem(),
            ValidFrom = certificate.NotBefore.ToUniversalTime(), ValidTo = certificate.NotAfter.ToUniversalTime()
        };
    }

    private (IRenderedComponent<CertificateDetail> Cut, Stub Api, CertificateRequest Request) Render()
    {
        var request = Issued();
        var api = new Stub(request);
        context.Services.AddSingleton(TimeProvider.System);
        context.Services.AddAutomationSnippets();
        context.AddAuthorization().SetAuthorized("alice");
        context.JSInterop.Mode = JSRuntimeMode.Loose;
        context.Services.AddSingleton(_ => new CertificateRequestsApiClient(new HttpClient(api) { BaseAddress = new Uri("http://api.test/") }));
        var cut = context.Render<CertificateDetail>(p => p.Add(x => x.Id, (Guid)request.Id));
        cut.WaitForAssertion(() => Assert.NotEmpty(cut.FindAll("[data-test='download-menu-toggle']")));
        return (cut, api, request);
    }

    [Theory]
    [InlineData("PEM", false, "format=pem&chain=false&pqc=false")]
    [InlineData("PEM", true, "format=pem&chain=true&pqc=false")]
    [InlineData("DER", true, "format=cer&chain=false&pqc=false")]
    [InlineData("PKCS#7", true, "format=p7b&chain=true&pqc=false")]
    public void EachButton_CallsTheServerRoute(string label, bool includeChain, string query)
    {
        var (cut, api, request) = Render();
        cut.Find("[data-test='download-menu-toggle']").Click();
        if (includeChain) cut.Find("#include-chain-check").Change(true);
        cut.FindAll("button.format-option").First(b => b.TextContent.Contains(label, StringComparison.Ordinal)).Click();

        cut.WaitForAssertion(() =>
            Assert.Contains($"/v1/certificate-requests/{request.Id}/certificate?{query}", api.Calls));
    }
}
