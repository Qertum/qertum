using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;

namespace Qertum.Services.Deployment.Probe;

/// <summary>
/// What the endpoint probe matches a served certificate against: the SHA-256 of each issued leaf's DER and the
/// names it carries. Filled at issuance and, for rows issued before this existed, by a start-up pass, so a probe
/// never parses every stored PEM.
/// </summary>
public static class CertificateMatchData
{
    /// <summary>Lowercase hex SHA-256 of <paramref name="der"/>.</summary>
    public static string Sha256Hex(byte[] der) => Convert.ToHexStringLower(SHA256.HashData(der));

    /// <summary>A name as stored and compared: trimmed, no trailing dot, lowercase.</summary>
    public static string NormalizeName(string name) => name.Trim().TrimEnd('.').ToLowerInvariant();

    /// <summary>
    /// Sets <see cref="CertificateRequest.LeafSha256"/> (and <see cref="CertificateRequest.PqcLeafSha256"/>) and adds the
    /// certificate's names to <paramref name="db"/>. A PEM that does not parse leaves everything unset.
    /// </summary>
    public static void Fill(CertificateRequest request, CertificateRequestDbContext db)
    {
        if (Read(request.CertificatePem) is not { } leaf)
            return;
        request.LeafSha256 = leaf.Sha256;
        request.PqcLeafSha256 = Read(request.PqcCertificatePem)?.Sha256;
        // Skips names already tracked: the queue consumer retries the issuing save in the same context, and a second
        // Add of the same key would throw on every retry.
        var tracked = db.CertificateNames.Local.Where(n => n.CertificateRequestId == request.Id).Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
        foreach (var name in leaf.Names.Where(tracked.Add))
            db.CertificateNames.Add(new CertificateName { CertificateRequestId = request.Id, Name = name });
    }

    /// <summary>Fills the match data of every row that has a certificate but no <see cref="CertificateRequest.LeafSha256"/>.</summary>
    /// <returns>How many rows were filled.</returns>
    public static async Task<int> BackfillAsync(CertificateRequestDbContext db, CancellationToken ct = default)
    {
        // Projected, so private-key columns are never read or decrypted.
        var rows = await db.CertificateRequests.AsNoTracking()
            .Where(r => r.LeafSha256 == null && r.CertificatePem != null && r.CertificatePem != "")
            .Select(r => new { r.Id, r.CertificatePem, r.PqcCertificatePem })
            .ToListAsync(ct);
        var filled = 0;
        foreach (var row in rows)
        {
            if (Read(row.CertificatePem) is not { } leaf)
                continue;
            var pqc = Read(row.PqcCertificatePem)?.Sha256;
            var id = row.Id;
            await db.CertificateRequests.Where(r => r.Id == id)
                .ExecuteUpdateAsync(u => u.SetProperty(r => r.LeafSha256, leaf.Sha256).SetProperty(r => r.PqcLeafSha256, pqc), ct);
            await db.CertificateNames.Where(n => n.CertificateRequestId == id).ExecuteDeleteAsync(ct);
            db.CertificateNames.AddRange(leaf.Names.Select(name => new CertificateName { CertificateRequestId = id, Name = name }));
            await db.SaveChangesAsync(ct);
            db.ChangeTracker.Clear();
            filled++;
        }
        return filled;
    }

    private sealed record Leaf(string Sha256, IReadOnlyList<string> Names);

    private static Leaf? Read(string? pem)
    {
        if (string.IsNullOrWhiteSpace(pem) || !PemEncoding.TryFind(pem, out var fields))
            return null;
        byte[] der;
        try
        {
            der = Convert.FromBase64String(pem[fields.Base64Data]);
        }
        catch (FormatException)
        {
            return null;
        }

        return new Leaf(Sha256Hex(der), Names(der));
    }

    /// <summary>
    /// The names in a certificate: DNS and IP SANs, or the common name when it has none; normalized, without empty or
    /// overlong ones. Empty for one that cannot be read.
    /// </summary>
    public static IReadOnlyList<string> Names(byte[] der)
    {
        var names = new SortedSet<string>(StringComparer.Ordinal);
        try
        {
            // Loading does not touch the public key, so composite and PQC leaves load too.
            using var certificate = X509CertificateLoader.LoadCertificate(der);
            foreach (var extension in certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>())
            {
                foreach (var dns in extension.EnumerateDnsNames())
                    names.Add(NormalizeName(dns));
                foreach (var ip in extension.EnumerateIPAddresses())
                    names.Add(DestinationAddressRules.Normalize(ip).ToString());
            }
            if (names.Count == 0 && certificate.GetNameInfo(X509NameType.SimpleName, false) is { Length: > 0 } cn)
                names.Add(NormalizeName(cn));
        }
        catch (CryptographicException)
        {
            // An unreadable certificate still gets its hash: the probe can match it, it just has no names.
        }
        names.RemoveWhere(n => n.Length == 0 || n.Length > DeploymentObservation.MaxIdentifierLength);
        return [.. names];
    }
}
