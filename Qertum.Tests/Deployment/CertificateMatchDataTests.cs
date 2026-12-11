using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Qertum.Services;
using Qertum.Services.Deployment.Probe;
using CertificateRequest = Qertum.Services.CertificateRequest;

namespace Qertum.Tests.Deployment;

public sealed class CertificateMatchDataTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    internal static (string Pem, byte[] Der) Leaf(string cn, Action<SubjectAlternativeNameBuilder>? sans)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest($"CN={cn}", key, HashAlgorithmName.SHA256);
        if (sans is not null)
        {
            var builder = new SubjectAlternativeNameBuilder();
            sans(builder);
            request.CertificateExtensions.Add(builder.Build());
        }
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return (cert.ExportCertificatePem(), cert.RawData);
    }

    private static CertificateRequest Issued(string pem, string? pqcPem = null) => new()
    {
        CommonName = $"{Guid.NewGuid():N}.local", RequestedBy = "seed", Type = "WebServer", Status = CertificateRequestStatus.Issued,
        CertificatePem = pem, PqcCertificatePem = pqcPem
    };

    // The queue consumer retries MarkAsIssuedAsync in the same context after a failed save.
    [Fact]
    public async Task Fill_CalledAgainBeforeASave_AddsEachNameOnce()
    {
        var (pem, _) = Leaf("retry.contoso.local", b => b.AddDnsName("retry.contoso.local"));
        var database = SharedInMemoryDatabase.Create(createSchema: true);
        await using var db = database.CreateContext();
        var request = Issued(pem);
        db.CertificateRequests.Add(request);

        CertificateMatchData.Fill(request, db);
        CertificateMatchData.Fill(request, db);
        await db.SaveChangesAsync(Ct);

        Assert.Equal(["retry.contoso.local"], await db.CertificateNames.Select(n => n.Name).ToListAsync(Ct));
    }

    [Fact]
    public async Task Fill_StoresLeafHashAndEveryDnsAndIpName()
    {
        var (pem, der) = Leaf("ignored.example", b =>
        {
            b.AddDnsName("WWW.Contoso.Local.");
            b.AddDnsName("*.apps.contoso.local");
            b.AddIpAddress(System.Net.IPAddress.Parse("10.0.0.5"));
        });
        var database = SharedInMemoryDatabase.Create(createSchema: true);
        await using var db = database.CreateContext();
        var request = Issued(pem);
        db.CertificateRequests.Add(request);

        CertificateMatchData.Fill(request, db);
        await db.SaveChangesAsync(Ct);

        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(der)), request.LeafSha256);
        Assert.Equal(CertificateMatchData.Sha256Hex(der), request.LeafSha256);
        Assert.Equal(["*.apps.contoso.local", "10.0.0.5", "www.contoso.local"],
            (await db.CertificateNames.Where(n => n.CertificateRequestId == request.Id).Select(n => n.Name).ToListAsync(Ct)).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Fill_WithoutSans_UsesTheCommonName()
    {
        var (pem, _) = Leaf("Only.Cn.Local", null);
        var database = SharedInMemoryDatabase.Create(createSchema: true);
        await using var db = database.CreateContext();
        var request = Issued(pem);
        db.CertificateRequests.Add(request);
        CertificateMatchData.Fill(request, db);
        await db.SaveChangesAsync(Ct);
        Assert.Equal("only.cn.local", (await db.CertificateNames.SingleAsync(Ct)).Name);
    }

    [Fact]
    public async Task Fill_PairedRequest_StoresBothHashes()
    {
        var (pem, _) = Leaf("a.local", b => b.AddDnsName("a.local"));
        var (pqcPem, pqcDer) = Leaf("a.local", b => b.AddDnsName("a.local"));
        var database = SharedInMemoryDatabase.Create(createSchema: true);
        await using var db = database.CreateContext();
        var request = Issued(pem, pqcPem);
        db.CertificateRequests.Add(request);
        CertificateMatchData.Fill(request, db);
        await db.SaveChangesAsync(Ct);
        Assert.Equal(CertificateMatchData.Sha256Hex(pqcDer), request.PqcLeafSha256);
        Assert.Equal(1, await db.CertificateNames.CountAsync(Ct));
    }

    [Fact]
    public async Task Backfill_FillsOnlyRowsMissingIt_AndIsIdempotent()
    {
        var database = SharedInMemoryDatabase.Create(createSchema: true);
        await using (var db = database.CreateContext())
        {
            db.CertificateRequests.Add(Issued(Leaf("a.local", b => b.AddDnsName("a.local")).Pem));
            db.CertificateRequests.Add(Issued(Leaf("b.local", b => b.AddDnsName("b.local")).Pem));
            db.CertificateRequests.Add(new CertificateRequest { CommonName = "p", RequestedBy = "seed", Type = "WebServer" });
            await db.SaveChangesAsync(Ct);
        }

        await using (var db = database.CreateContext())
            Assert.Equal(2, await CertificateMatchData.BackfillAsync(db, Ct));
        await using (var db = database.CreateContext())
        {
            Assert.Equal(0, await CertificateMatchData.BackfillAsync(db, Ct));
            Assert.Equal(2, await db.CertificateNames.CountAsync(Ct));
        }
    }
}
