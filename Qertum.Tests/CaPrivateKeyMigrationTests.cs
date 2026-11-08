using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging.Abstractions;
using System.Security.Cryptography;
using Qertum.Services;

namespace Qertum.Tests;

public sealed class CaPrivateKeyMigrationTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "ca-key-migration-" + Guid.NewGuid().ToString("N"));
    private readonly EphemeralDataProtectionProvider _provider = new();

    [Fact]
    public void LoadingALegacyCa_EncryptsTheExistingKey_AndItStillSignsAfterRestart()
    {
        var generator = CreateGenerator();
        generator.GenerateCa(new GenerateCaRequest { CommonName = "Legacy CA", KeyAlgorithm = CertificateKeyAlgorithm.EcdsaP256 });
        var path = Path.Combine(_directory, "ca.key");
        var protector = _provider.CreateProtector("Qertum.CaPrivateKey");
        var plain = protector.Unprotect(File.ReadAllText(path));
        File.WriteAllText(path, plain);

        _ = CreateGenerator().GetCaCertificatePem();

        var encrypted = File.ReadAllText(path);
        Assert.DoesNotContain("-----BEGIN", encrypted);
        Assert.Equal(plain, protector.Unprotect(encrypted));
        var issued = CreateGenerator().GenerateCertificate(new CertificateRequest
        {
            CommonName = "after-upgrade.example", Type = "WebServer", KeyAlgorithm = CertificateKeyAlgorithm.EcdsaP256
        }, new CaSettings { PqcStage = PqcStage.Off });
        Assert.NotEmpty(issued.CertificatePem);
        if (!OperatingSystem.IsWindows())
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
    }

    private CertificateGenerator CreateGenerator() =>
        new(_provider, new CaDataOptions { Directory = _directory }, NullLogger<CertificateGenerator>.Instance);

    [Fact]
    public void StartupMigration_EncryptsLegacyAndIssuerKeys_AndIsIdempotent()
    {
        var paths = new[]
        {
            Path.Combine(_directory, "ca.key"),
            Path.Combine(_directory, "issuers", Guid.NewGuid().ToString("N"), "ca.key")
        };
        const string plain = "-----BEGIN PRIVATE KEY-----\nlegacy fixture\n-----END PRIVATE KEY-----";
        foreach (var path in paths)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, plain);
        }

        Assert.Equal(2, CaPrivateKeyAtRest.EncryptPlainKeyFiles(_directory, _provider));
        var encrypted = paths.Select(File.ReadAllText).ToArray();
        Assert.Equal(0, CaPrivateKeyAtRest.EncryptPlainKeyFiles(_directory, _provider));

        var protector = _provider.CreateProtector("Qertum.CaPrivateKey");
        for (var i = 0; i < paths.Length; i++)
        {
            Assert.Equal(encrypted[i], File.ReadAllText(paths[i]));
            Assert.Equal(plain, protector.Unprotect(encrypted[i]));
        }
        Assert.Empty(Directory.EnumerateFiles(_directory, "*.tmp-*", SearchOption.AllDirectories));
    }

    [Fact]
    public void StartupMigration_ProtectionFailureLeavesTheOriginalKeyIntact()
    {
        Directory.CreateDirectory(_directory);
        var path = Path.Combine(_directory, "ca.key");
        const string plain = "-----BEGIN PRIVATE KEY-----\nlegacy fixture";
        File.WriteAllText(path, plain);

        Assert.Throws<CryptographicException>(() =>
            CaPrivateKeyAtRest.EncryptPlainKeyFiles(_directory, new UnavailableProtector()));

        Assert.Equal(plain, File.ReadAllText(path));
        Assert.Empty(Directory.EnumerateFiles(_directory, "*.tmp-*", SearchOption.AllDirectories));
    }

    private sealed class UnavailableProtector : IDataProtectionProvider, IDataProtector
    {
        public IDataProtector CreateProtector(string purpose) => this;
        public byte[] Protect(byte[] plaintext) => throw new CryptographicException("Protection unavailable.");
        public byte[] Unprotect(byte[] protectedData) => throw new CryptographicException("Protection unavailable.");
    }

    public void Dispose()
    {
        if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
    }
}
