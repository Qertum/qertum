using System.Text.Json;
using Qertum.Cli.Api;

namespace Qertum.Cli.Auth;

internal static class TokenCache
{
    private const string FolderName = "Qertum";
    private const string FileName = "cli-session.json";

    private static readonly string? CacheFile =
        ResolveCacheFile(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));

    /// <summary>
    /// The session file under the user's local application data folder. The folder comes from the environment
    /// (<c>LOCALAPPDATA</c>, or <c>XDG_DATA_HOME</c>/<c>HOME</c> on Unix), so only an absolute folder is accepted and
    /// the result must stay inside it: <c>&lt;folder&gt;/Qertum/cli-session.json</c> and nothing else. Null when the
    /// folder is missing or relative (a relative one would put the tokens in the working directory).
    /// </summary>
    internal static string? ResolveCacheFile(string? localAppData)
    {
        if (string.IsNullOrEmpty(localAppData) || !Path.IsPathFullyQualified(localAppData)) return null;
        var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(localAppData)) + Path.DirectorySeparatorChar;
        var file = Path.GetFullPath(Path.Combine(root, FolderName, FileName));
        return file.StartsWith(root, StringComparison.Ordinal) ? file : null;
    }

    private static string RequireCacheFile() => CacheFile ?? throw new InvalidOperationException(
        "Cannot find the local application data folder for the session file; set HOME (Unix) or LOCALAPPDATA (Windows).");

    // The file holds a live access token and a refresh token: owner only, whatever the umask says.
    private const UnixFileMode OwnerFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode OwnerDirectory = OwnerFile | UnixFileMode.UserExecute;

    public static CachedSession? Load() => CacheFile is null ? null : Load(CacheFile);

    internal static CachedSession? Load(string path)
    {
        if (!File.Exists(path)) return null;
        try
        {
            using var fs = File.OpenRead(path);
            return JsonSerializer.Deserialize(fs, CliFileJsonContext.Default.CachedSession);
        }
        catch
        {
            return null;
        }
    }

    public static void Save(CachedSession session) => Save(session, RequireCacheFile());

    /// <summary>
    /// Writes the session through <see cref="SecretFile"/>: a new owner-only file beside the target replaces it, so a
    /// readable file an older qca left is replaced and a symbolic link planted at the path is replaced, never followed.
    /// </summary>
    internal static void Save(CachedSession session, string path)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(path))!;
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(directory, OwnerDirectory);
            File.SetUnixFileMode(directory, OwnerDirectory);
        }
        else
        {
            Directory.CreateDirectory(directory);
        }
        SecretFile.Write(path, JsonSerializer.SerializeToUtf8Bytes(session, CliFileJsonContext.Default.CachedSession), overwrite: true);
    }

    public static void Clear()
    {
        if (CacheFile is not null && File.Exists(CacheFile))
            File.Delete(CacheFile);
    }

    public static string CacheFilePath => RequireCacheFile();
}
