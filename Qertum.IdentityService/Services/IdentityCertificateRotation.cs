using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using OpenIddict.Validation;
using Qertum.IdentityService.Configuration;
using Qertum.ServiceDefaults.Secrets;

namespace Qertum.IdentityService.Services;

/// <summary>
/// The IdP's signing and grant-encryption keys as the stores keep them under <c>keys/</c>, read on the injected
/// clock. One instance feeds both OpenIddict's options and the periodic rotation check, so they always agree on what
/// "due" means.
/// </summary>
internal sealed class IdentityCertificateSource(
    string dataPath, IdentityServiceOptions options, ISecretProtector protector, TimeProvider clock)
{
    private const string SigningSubject = "CN=Qertum IDM Signing";
    private const string EncryptionSubject = "CN=Qertum IDM Encryption";

    private readonly Lock _ensuring = new();
    private readonly string _keysDirectory = Path.Combine(dataPath, "keys");
    private readonly Lazy<(TokenSigningState State, string? Replaced)> _signing =
        new(() => TokenSigningState.Apply(dataPath, options.TokenSigningAlgorithm, clock.GetUtcNow()));

    /// <summary>The algorithm this start replaced, for the audit log; null when it did not change.</summary>
    public string? ReplacedSigningAlgorithm => _signing.Value.Replaced;

    /// <summary>
    /// Usable signing and encryption credentials, the one that is used first; creates a replacement when one is due.
    /// During the overlap after a change of algorithm the previous algorithm's keys follow.
    /// </summary>
    public (IReadOnlyList<SigningCredentials> Signing, IReadOnlyList<EncryptingCredentials> Encryption) Ensure()
    {
        // One at a time: two callers finding the same key due would each create one, and may write the same file name.
        lock (_ensuring) return EnsureLocked();
    }

    private (IReadOnlyList<SigningCredentials> Signing, IReadOnlyList<EncryptingCredentials> Encryption) EnsureLocked()
    {
        var lifetime = TimeSpan.FromDays(options.CertificateLifetimeDays);
        var renewBefore = TimeSpan.FromDays(options.CertificateRenewBeforeDays);
        var now = clock.GetUtcNow();
        var state = _signing.Value.State;
        var rsaSigns = state.Algorithm == TokenSigningState.Rs256;
        var overlap = state.OverlapsAt(now);

        IEnumerable<SigningCredentials> rsa = rsaSigns || overlap
            ? IdentityCertificateStore.EnsureCertificates(_keysDirectory, IdentityCertificateStore.SigningRole,
                    SigningSubject, lifetime, renewBefore, now, protector, createWhenDue: rsaSigns)
                .Select(c => new SigningCredentials(rsaSigns ? new X509SecurityKey(c) : VerifyOnly(c), SecurityAlgorithms.RsaSha256))
            : [];
        IEnumerable<SigningCredentials> mlDsa = !rsaSigns || overlap
            ? ProtectedKeyStore.Load(_keysDirectory, ProtectedKeyStore.SigningRole, MlDsaSigningKey.Algorithm, lifetime, renewBefore, now,
                    protector, createWhenDue: !rsaSigns)
                .Select(k => new SigningCredentials(new MlDsaSigningKey(k.Secret), MlDsaSigningKey.Algorithm))
            : [];

        return ([.. rsaSigns ? rsa.Concat(mlDsa) : mlDsa.Concat(rsa)], GrantKeys(lifetime, renewBefore, now));
    }

    /// <summary>
    /// What codes, refresh tokens and the other grants only this provider reads are encrypted with: an AES-256 key, so
    /// nothing recorded today depends on RSA. The RSA certificates earlier versions wrapped them with still decrypt for
    /// <see cref="TokenSigningState.Overlap"/> after the first AES key was made; OpenIddict always encrypts with a
    /// symmetric key when it has one.
    /// </summary>
    private List<EncryptingCredentials> GrantKeys(TimeSpan lifetime, TimeSpan renewBefore, DateTimeOffset now)
    {
        var keys = ProtectedKeyStore.Load(_keysDirectory, ProtectedKeyStore.GrantRole, SecurityAlgorithms.Aes256KW, lifetime, renewBefore, now, protector);
        var credentials = keys.Select(k => new EncryptingCredentials(
            new SymmetricSecurityKey(k.Secret) { KeyId = Base64UrlEncoder.Encode(SHA256.HashData([.. "Qertum grant key ID"u8, .. k.Secret])) },
            SecurityAlgorithms.Aes256KW, SecurityAlgorithms.Aes256CbcHmacSha512)).ToList();

        if (now < keys.Min(k => k.CreatedUtc) + TokenSigningState.Overlap)
            credentials.AddRange(IdentityCertificateStore.EnsureCertificates(_keysDirectory, IdentityCertificateStore.EncryptionRole,
                    EncryptionSubject, lifetime, renewBefore, now, protector, createWhenDue: false)
                .Select(c => new EncryptingCredentials(new X509SecurityKey(c), SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256CbcHmacSha512)));
        return credentials;
    }

    /// <summary>
    /// A retiring certificate as its public key under the same key ID. OpenIddict signs with an X.509 key whenever one is
    /// registered, whatever the order, so handing it the certificate would keep signing with RSA; without the private key
    /// that is impossible.
    /// </summary>
    private static RsaSecurityKey VerifyOnly(X509Certificate2 certificate)
    {
        using var rsa = certificate.GetRSAPublicKey()!;
        return new RsaSecurityKey(rsa.ExportParameters(includePrivateParameters: false)) { KeyId = certificate.Thumbprint };
    }
}

/// <summary>
/// Registers every usable key with OpenIddict each time its options are built. Built once at startup, and again whenever
/// <see cref="IdentityCertificateRotationService"/> clears the cached options after the set of usable keys changed.
/// </summary>
internal sealed class IdentityCertificateOptionsSetup(IdentityCertificateSource source)
    : IConfigureOptions<OpenIddictServerOptions>
{
    public void Configure(OpenIddictServerOptions options)
    {
        var (signing, encryption) = source.Ensure();

        // OpenIddict signs and encrypts with the first.
        options.SigningCredentials.AddRange(signing);
        options.EncryptionCredentials.AddRange(encryption);
    }
}

/// <summary>
/// Rotation while running: every <c>IdentityService:CertificateRotationCheckHours</c> it lets the
/// stores create a due replacement, and when the usable set differs from what OpenIddict has
/// registered (a new key, or one that expired) it drops the cached server and validation options
/// so the next request rebuilds them — publishing the new key and dropping the expired one
/// without a restart.
/// </summary>
internal sealed class IdentityCertificateRotationService(
    IdentityCertificateSource source,
    IdentityServiceOptions identityOptions,
    IOptionsMonitor<OpenIddictServerOptions> serverOptions,
    IOptionsMonitorCache<OpenIddictServerOptions> serverOptionsCache,
    IOptionsMonitorCache<OpenIddictValidationOptions> validationOptionsCache,
    TimeProvider clock,
    ILogger<IdentityCertificateRotationService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromHours(identityOptions.CertificateRotationCheckHours);
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await Task.Delay(interval, clock, stoppingToken); }
            catch (OperationCanceledException) { break; }

            try
            {
                await CheckOnceAsync(stoppingToken);
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                // Registered keys stay as they are; the next tick tries again.
                logger.LogWarning(ex, "Identity certificate rotation check failed; retrying in {Interval}.", interval);
            }
        }
    }

    /// <summary>Returns true when the usable certificates changed and OpenIddict's options were rebuilt.</summary>
    internal Task<bool> CheckOnceAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        // On disk first: a failure here leaves the registered keys untouched.
        var (signing, encryption) = source.Ensure();
        var usable = KeyIds(signing.Select(c => c.Key).Concat(encryption.Select(c => c.Key)));

        var current = serverOptions.CurrentValue;
        var registered = KeyIds(current.SigningCredentials.Select(c => c.Key).Concat(current.EncryptionCredentials.Select(c => c.Key)));

        if (usable.SetEquals(registered))
            return Task.FromResult(false);

        // Server first: the validation options (UseLocalServer) are built from the server's.
        serverOptionsCache.TryRemove(Options.DefaultName);
        validationOptionsCache.TryRemove(Options.DefaultName);
        logger.LogInformation(
            "Identity keys changed ({Added} added, {Removed} removed); OpenIddict keys reloaded.",
            usable.Except(registered).Count(), registered.Except(usable).Count());
        return Task.FromResult(true);
    }

    /// <summary>A certificate's key ID is its thumbprint; an ML-DSA key's is its own (case-sensitive) thumbprint.</summary>
    private static HashSet<string> KeyIds(IEnumerable<SecurityKey> keys) => keys.Select(k => k.KeyId).ToHashSet(StringComparer.Ordinal);
}
