using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Qertum.Services.Deployment.Probe;

/// <summary>
/// Whether a certificate request is one the endpoint probe looks for, and under which names. Only an issued,
/// unexpired TLS server certificate (EKU serverAuth, or no EKU; not a CA) that its owner has not opted out.
/// Picking the newest request of a renewal chain is the caller's query.
/// </summary>
public static class ProbeEligibility
{
    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

    /// <summary>The verdict: probeable or why not, the names to probe, and the names that cannot be probed (wildcards).</summary>
    public sealed record Decision(bool Probeable, string? Reason, IReadOnlyList<string> Names, IReadOnlyList<string> NotProbeableNames);

    /// <summary>Evaluates <paramref name="request"/> at <paramref name="nowUtc"/>.</summary>
    public static Decision Evaluate(CertificateRequest request, DateTime nowUtc)
    {
        using var certificate = Load(request.CertificatePem);
        var (names, wildcards) = certificate is null ? ([], []) : Names(certificate);
        Decision No(string reason) => new(false, reason, names, wildcards);

        if (request.Status != CertificateRequestStatus.Issued || certificate is null) return No("not issued");
        if (request.ValidTo is { } validTo && validTo <= nowUtc) return No("expired");
        if (certificate.NotAfter.ToUniversalTime() <= nowUtc) return No("expired");
        if (certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(b => b.CertificateAuthority)) return No("a CA certificate");
        var ekus = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().ToList();
        if (ekus.Count > 0 && !ekus.Any(e => e.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value == ServerAuthOid)))
            return No("not a TLS server certificate");
        if (request.ProbeExcluded) return No("never probe is set");
        if (names.Count == 0) return No("only wildcard names");
        return new Decision(true, null, names, wildcards);
    }

    private static X509Certificate2? Load(string? pem)
    {
        if (string.IsNullOrWhiteSpace(pem) || !PemEncoding.TryFind(pem, out var fields)) return null;
        try
        {
            return X509CertificateLoader.LoadCertificate(Convert.FromBase64String(pem[fields.Base64Data]));
        }
        catch (Exception e) when (e is FormatException or CryptographicException)
        {
            return null;
        }
    }

    private static (List<string> Names, List<string> Wildcards) Names(X509Certificate2 certificate)
    {
        var names = new SortedSet<string>(StringComparer.Ordinal);
        var wildcards = new SortedSet<string>(StringComparer.Ordinal);
        var anySan = false;
        foreach (var san in certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>())
        {
            foreach (var dns in san.EnumerateDnsNames())
            {
                anySan = true;
                var name = CertificateMatchData.NormalizeName(dns);
                (name.Contains('*') ? wildcards : names).Add(name);
            }
            foreach (var ip in san.EnumerateIPAddresses())
            {
                anySan = true;
                names.Add(DestinationAddressRules.Normalize(ip).ToString());
            }
        }
        if (!anySan && certificate.GetNameInfo(X509NameType.SimpleName, false) is { Length: > 0 } cn)
        {
            var name = CertificateMatchData.NormalizeName(cn);
            (name.Contains('*') ? wildcards : names).Add(name);
        }
        return ([.. names], [.. wildcards]);
    }
}
