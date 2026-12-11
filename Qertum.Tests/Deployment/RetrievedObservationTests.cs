using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using CertificateRequest = Qertum.Services.CertificateRequest;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Services;
using Qertum.Tests.Issuers;

namespace Qertum.Tests.Deployment;

/// <summary>
/// Downloads go through the server, which records a retrieval (no address) and builds the same bytes the web UI built
/// in the browser before: leaf PEM, leaf plus the CA certificate from <c>/v1/ca/certificate</c>, DER, PKCS#7.
/// </summary>
public sealed class RetrievedObservationTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static async Task<(IssuerApiHost Host, CertificateRequest Request)> IssuedAsync()
    {
        var host = new IssuerApiHost();
        host.Kit.InitializeLegacy();
        var issued = host.Kit.Legacy.GenerateCertificate(new CertificateRequest { CommonName = "dl.contoso.local", Type = "WebServer" },
            new CaSettings { PqcStage = PqcStage.Off });
        var request = new CertificateRequest
        {
            CommonName = "dl.contoso.local", RequestedBy = "seed", Type = "WebServer", Status = CertificateRequestStatus.Issued,
            CertificatePem = issued.CertificatePem, PrivateKeyPem = issued.PrivateKeyPem, SerialNumber = issued.SerialNumber,
            ValidFrom = issued.ValidFrom, ValidTo = issued.ValidTo
        };
        // The host's own context: the kit's CreateContext encrypts the key under a throwaway Data Protection key.
        using var scope = host.Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
        db.CertificateRequests.Add(request);
        await db.SaveChangesAsync(Ct);
        return (host, request);
    }

    private static async Task<List<DeploymentObservation>> RowsAsync(IssuerApiHost host)
    {
        await using var db = host.Kit.Database.CreateContext();
        return await db.DeploymentObservations.AsNoTracking().ToListAsync(Ct);
    }

    private static async Task<byte[]> GetBytesAsync(HttpClient client, string url)
    {
        var response = await client.GetAsync(url, Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsByteArrayAsync(Ct);
    }

    [Theory]
    [InlineData("certificate")]
    [InlineData("private-key")]
    [InlineData("pfx")]
    public async Task EachDownloadRoute_RecordsOneRetrieval(string route)
    {
        var (host, request) = await IssuedAsync();
        await using var _ = host;
        var admin = host.Sub("sub-alice");

        for (var i = 0; i < 2; i++)
        {
            var response = route == "pfx"
                ? await admin.PostAsJsonAsync($"/v1/certificate-requests/{request.Id}/pfx", new { password = "pw-123456" }, Ct)
                : await admin.GetAsync($"/v1/certificate-requests/{request.Id}/{route}", Ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        var row = Assert.Single(await RowsAsync(host));
        Assert.Equal((request.Id, DeploymentObservationSource.Retrieved, (string?)null), (row.CertificateRequestId, row.Source, row.Address));
        Assert.True(row.LastSeenUtc >= row.FirstSeenUtc);
    }

    [Fact]
    public async Task AnUnknownRequest_RecordsNothing()
    {
        var (host, _) = await IssuedAsync();
        await using var _host = host;
        Assert.Equal(HttpStatusCode.NotFound,
            (await host.Sub("sub-alice").GetAsync($"/v1/certificate-requests/{Guid.NewGuid()}/certificate", Ct)).StatusCode);
        Assert.Empty(await RowsAsync(host));
    }

    [Fact]
    public async Task TheBytes_MatchWhatTheWebUiBuiltInTheBrowser()
    {
        var (host, request) = await IssuedAsync();
        await using var _host = host;
        var admin = host.Sub("sub-alice");
        var leafPem = request.CertificatePem!;
        var caPem = Encoding.ASCII.GetString(await GetBytesAsync(admin, "/v1/ca/certificate?format=pem"));
        using var leaf = X509Certificate2.CreateFromPem(leafPem);
        using var ca = X509Certificate2.CreateFromPem(caPem);
        var url = $"/v1/certificate-requests/{request.Id}/certificate";

        Assert.Equal(Encoding.ASCII.GetBytes(leafPem), await GetBytesAsync(admin, url + "?format=pem"));
        Assert.Equal(Encoding.ASCII.GetBytes(leafPem.TrimEnd() + "\n" + caPem), await GetBytesAsync(admin, url + "?format=pem&chain=true"));
        Assert.Equal(leaf.Export(X509ContentType.Cert), await GetBytesAsync(admin, url + "?format=cer"));
        Assert.Equal(leaf.Export(X509ContentType.Cert), await GetBytesAsync(admin, url + "?format=cer&chain=true"));
        Assert.Equal(Thumbprints(new X509Certificate2Collection(leaf).Export(X509ContentType.Pkcs7)!),
            Thumbprints(await GetBytesAsync(admin, url + "?format=p7b")));
        Assert.Equal(Thumbprints(new X509Certificate2Collection(new[] { leaf, ca }).Export(X509ContentType.Pkcs7)!),
            Thumbprints(await GetBytesAsync(admin, url + "?format=p7b&chain=true")));
    }

    private static string[] Thumbprints(byte[] pkcs7)
    {
        var cms = new System.Security.Cryptography.Pkcs.SignedCms();
        cms.Decode(pkcs7);
        return [.. cms.Certificates.Select(c => c.Thumbprint).Order()];
    }
}
