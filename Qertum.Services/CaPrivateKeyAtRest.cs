using Microsoft.AspNetCore.DataProtection;

namespace Qertum.Services;

/// <summary>Upgrades legacy plaintext CA key files using the existing CA Data Protection purpose.</summary>
public static class CaPrivateKeyAtRest
{
    /// <summary>
    /// Encrypts legacy and per-issuer <c>ca.key</c> files before the API accepts requests.
    /// Each replacement is atomic; a protection or write failure leaves the original intact and stops startup.
    /// </summary>
    /// <param name="caDataDirectory">The CA data directory.</param>
    /// <param name="provider">The installation's existing Data Protection provider.</param>
    /// <returns>The number of plaintext files encrypted.</returns>
    public static int EncryptPlainKeyFiles(string caDataDirectory, IDataProtectionProvider provider)
    {
        var protector = provider.CreateProtector("Qertum.CaPrivateKey");
        var count = EncryptIfPresent(Path.Combine(caDataDirectory, "ca.key"), protector);
        var issuersDirectory = Path.Combine(caDataDirectory, "issuers");
        if (Directory.Exists(issuersDirectory))
            foreach (var directory in Directory.EnumerateDirectories(issuersDirectory))
                count += EncryptIfPresent(Path.Combine(directory, "ca.key"), protector);
        return count;
    }

    internal static string Read(string path, IDataProtector protector)
    {
        var stored = File.ReadAllText(path);
        if (!IsPlain(stored)) return protector.Unprotect(stored);
        Encrypt(path, stored, protector);
        return stored;
    }

    private static int EncryptIfPresent(string path, IDataProtector protector)
    {
        if (!File.Exists(path)) return 0;
        var stored = File.ReadAllText(path);
        if (!IsPlain(stored)) return 0;
        Encrypt(path, stored, protector);
        return 1;
    }

    private static bool IsPlain(string stored) => stored.StartsWith("-----BEGIN", StringComparison.Ordinal);

    private static void Encrypt(string path, string plain, IDataProtector protector)
    {
        var encrypted = protector.Protect(plain);
        var temporary = path + ".tmp-" + Guid.NewGuid().ToString("N");
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        try
        {
            using (var writer = new StreamWriter(new FileStream(temporary, options)))
                writer.Write(encrypted);
            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}
