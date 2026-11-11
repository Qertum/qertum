using System.Diagnostics;

namespace Qertum.Tests.Crypto;

/// <summary>Locates and runs an OpenSSL 3 binary for interoperability tests, which skip without one.</summary>
internal static class OpenSslTool
{
    /// <summary>An OpenSSL 3 binary: <c>QERTUM_OPENSSL</c>, Homebrew's, or the one on PATH, if it is version 3.</summary>
    public static string? Find() => FindFirst(version => version.Major == 3);

    /// <summary>
    /// The first OpenSSL binary of at least <paramref name="major"/>.<paramref name="minor"/>, of any later major
    /// version too: <c>QERTUM_OPENSSL</c>, Homebrew's OpenSSL 3 or latest OpenSSL, or the one on PATH. For tests that
    /// need a newer OpenSSL than <see cref="Find"/> returns, such as 3.6 for post-quantum keys (OpenSSL 4 reads them too).
    /// </summary>
    public static string? FindAtLeast(int major, int minor) => FindFirst(version => version.CompareTo((major, minor)) >= 0);

    private static string? FindFirst(Func<(int Major, int Minor), bool> accept)
    {
        string?[] candidates =
        [
            Environment.GetEnvironmentVariable("QERTUM_OPENSSL"),
            "/opt/homebrew/opt/openssl@3/bin/openssl",
            "/usr/local/opt/openssl@3/bin/openssl",
            "/opt/homebrew/opt/openssl/bin/openssl",
            "/usr/local/opt/openssl/bin/openssl",
            "openssl"
        ];
        foreach (var candidate in candidates.OfType<string>())
        {
            try
            {
                if (Version(candidate) is { } version && accept(version))
                    return candidate;
            }
            catch (System.ComponentModel.Win32Exception)
            {
                // Not installed at this path.
            }
        }

        return null;
    }

    /// <summary>The major and minor version an OpenSSL binary reports, or null when it is not OpenSSL (LibreSSL, say).</summary>
    private static (int Major, int Minor)? Version(string openSsl)
    {
        var (exitCode, output) = Run(openSsl, "version");
        var match = System.Text.RegularExpressions.Regex.Match(output, @"^OpenSSL (\d+)\.(\d+)");
        return exitCode == 0 && match.Success ? (int.Parse(match.Groups[1].Value), int.Parse(match.Groups[2].Value)) : null;
    }

    public static (int ExitCode, string Output) Run(string fileName, string arguments)
    {
        // stdin must be a pipe: the test host sometimes hands children a socket, and OpenSSL's console
        // setup fails on a socket (tcgetattr errno 102) even when -passin supplies the passphrase.
        using var process = Process.Start(new ProcessStartInfo(fileName, arguments)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        })!;
        process.StandardInput.Close();
        var output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
        process.WaitForExit();
        return (process.ExitCode, output);
    }
}
