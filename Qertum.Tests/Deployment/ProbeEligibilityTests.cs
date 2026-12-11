using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Qertum.Services;
using Qertum.Services.Deployment.Probe;
using CertificateRequest = Qertum.Services.CertificateRequest;

namespace Qertum.Tests.Deployment;

public sealed class ProbeEligibilityTests
{
    private static readonly DateTime Now = new(2026, 12, 9, 12, 0, 0, DateTimeKind.Utc);

    internal static string Pem(string cn, Action<SubjectAlternativeNameBuilder>? sans, string? eku = "1.3.6.1.5.5.7.3.1", bool ca = false)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest($"CN={cn}", key, HashAlgorithmName.SHA256);
        if (sans is not null)
        {
            var builder = new SubjectAlternativeNameBuilder();
            sans(builder);
            request.CertificateExtensions.Add(builder.Build());
        }
        if (eku is not null)
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(eku)], false));
        if (ca)
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var cert = request.CreateSelfSigned(new DateTimeOffset(Now.AddDays(-1)), new DateTimeOffset(Now.AddDays(30)));
        return cert.ExportCertificatePem();
    }

    private static CertificateRequest Issued(string pem, Action<CertificateRequest>? change = null)
    {
        var request = new CertificateRequest
        {
            CommonName = "x", RequestedBy = "seed", Status = CertificateRequestStatus.Issued, CertificatePem = pem,
            ValidFrom = Now.AddDays(-1), ValidTo = Now.AddDays(30)
        };
        change?.Invoke(request);
        return request;
    }

    private static readonly string WebPem = Pem("www.contoso.local", b => b.AddDnsName("www.contoso.local"));

    public static TheoryData<string, CertificateRequest> NotProbeable => new()
    {
        { "not a TLS server certificate", Issued(Pem("client", b => b.AddDnsName("client.local"), "1.3.6.1.5.5.7.3.2")) },
        { "a CA certificate", Issued(Pem("ca", b => b.AddDnsName("ca.local"), null, ca: true)) },
        { "never probe is set", Issued(WebPem, r => r.ProbeExcluded = true) },
        { "not issued", Issued(WebPem, r => r.Status = CertificateRequestStatus.Revoked) },
        { "expired", Issued(WebPem, r => r.ValidTo = Now.AddSeconds(-1)) },
        { "only wildcard names", Issued(Pem("*.apps.local", b => b.AddDnsName("*.apps.local"))) },
    };

    [Theory]
    [MemberData(nameof(NotProbeable))]
    public void NotProbeable_SaysWhy(string reason, CertificateRequest request)
    {
        var decision = ProbeEligibility.Evaluate(request, Now);
        Assert.False(decision.Probeable);
        Assert.Equal(reason, decision.Reason);
    }

    [Fact]
    public void ServerCertificate_WithoutEku_IsProbeable()
    {
        var decision = ProbeEligibility.Evaluate(Issued(Pem("a.local", b => b.AddDnsName("a.local"), null)), Now);
        Assert.True(decision.Probeable);
        Assert.Null(decision.Reason);
    }

    [Fact]
    public void Names_SkipWildcards_UseCnOnlyWithoutSans()
    {
        var withSans = ProbeEligibility.Evaluate(Issued(Pem("cn.local", b =>
        {
            b.AddDnsName("WWW.Contoso.Local");
            b.AddDnsName("*.apps.contoso.local");
        })), Now);
        Assert.Equal(["www.contoso.local"], withSans.Names);
        Assert.Equal(["*.apps.contoso.local"], withSans.NotProbeableNames);

        var cnOnly = ProbeEligibility.Evaluate(Issued(Pem("Only.Cn.Local", null)), Now);
        Assert.Equal(["only.cn.local"], cnOnly.Names);
    }

    [Fact]
    public void IpSan_IsAName()
    {
        var decision = ProbeEligibility.Evaluate(Issued(Pem("ip", b => b.AddIpAddress(IPAddress.Parse("10.1.2.3")))), Now);
        Assert.Equal(["10.1.2.3"], decision.Names);
    }
}
