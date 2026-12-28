using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Qertum.IdentityService.Stores;
using Qertum.ServiceDefaults.Secrets;

namespace Qertum.IdentityService.Services;

/// <summary>A key made of 32 random bytes: the seed of an ML-DSA-65 key, or an AES-256 key.</summary>
internal sealed record ProtectedKey(string Algorithm, DateTimeOffset CreatedUtc, DateTimeOffset ExpiresUtc, byte[] Secret);

/// <summary>
/// The provider's keys that are not certificates, under <c>keys/</c>, one encrypted <c>{role}-*.key</c> file each, rotated
/// like the RSA certificates (<see cref="IdentityCertificateStore"/>): a replacement is added before the newest expires
/// and every unexpired key stays usable.
/// </summary>
internal static class ProtectedKeyStore
{
    /// <summary>Role of the ML-DSA token-signing keys.</summary>
    public const string SigningRole = "mldsa-signing";

    /// <summary>Role of the keys that encrypt codes and refresh tokens.</summary>
    public const string GrantRole = "grant-encryption";

    private const int SecretLength = 32;

    /// <summary>Usable keys, newest expiry first. With <paramref name="createWhenDue"/>, adds a replacement when none outlives <paramref name="renewBefore"/>.</summary>
    public static IReadOnlyList<ProtectedKey> Load(string keysDirectory, string role, string algorithm, TimeSpan lifetime, TimeSpan renewBefore,
        DateTimeOffset now, ISecretProtector protector, bool createWhenDue = true)
    {
        Directory.CreateDirectory(keysDirectory);
        var keys = Directory.EnumerateFiles(keysDirectory, $"{role}-*.key").Select(path => Read(path, algorithm, protector))
            .OfType<ProtectedKey>().Where(k => k.ExpiresUtc > now).OrderByDescending(k => k.ExpiresUtc).ToList();

        if (createWhenDue && (keys.Count == 0 || keys[0].ExpiresUtc <= now + renewBefore))
            keys.Insert(0, Create(keysDirectory, role, algorithm, lifetime, now, protector));
        return keys;
    }

    /// <summary>The key, or null for a file that cannot be read: one damaged file must not stop the provider (a new key is made).</summary>
    private static ProtectedKey? Read(string path, string algorithm, ISecretProtector protector)
    {
        try
        {
            var key = JsonSerializer.Deserialize<ProtectedKey>(protector.Unprotect(File.ReadAllBytes(path)));
            return key is { Secret.Length: SecretLength } && key.Algorithm == algorithm ? key : null;
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException)
        {
            return null;
        }
    }

    private static ProtectedKey Create(string keysDirectory, string role, string algorithm, TimeSpan lifetime, DateTimeOffset now,
        ISecretProtector protector)
    {
        var path = Path.Combine(keysDirectory,
            $"{role}-{now.UtcDateTime.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture)}.key");
        var bytes = protector.Protect(JsonSerializer.SerializeToUtf8Bytes(
            new ProtectedKey(algorithm, now, now + lifetime, RandomNumberGenerator.GetBytes(SecretLength))));
        PrivateStoreFile.Write(path, stream => stream.Write(bytes));

        // Back through the path every later start uses, so a storage problem shows now and not after a restart.
        return Read(path, algorithm, protector) ?? throw new InvalidOperationException($"The new key {path} could not be read back.");
    }
}
