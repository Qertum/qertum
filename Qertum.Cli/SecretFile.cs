namespace Qertum.Cli;

/// <summary>
/// Writes key material (private keys, PKCS#12 bundles) so only the file's owner can read it. A plain
/// <c>File.WriteAllBytesAsync</c> gets the umask's mode, often 0644, which every local user can read.
/// </summary>
internal static class SecretFile
{
    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    /// <summary>
    /// Writes <paramref name="bytes"/> to <paramref name="path"/> with mode 0600 (Unix; Windows has no mode and relies on
    /// the folder's ACLs). Without <paramref name="overwrite"/> an existing file (or link) is refused
    /// (<see cref="IOException"/>) and left as it is. With it the bytes go to a new owner-only file beside the target,
    /// which then replaces the target's directory entry: a symbolic link planted at the path is replaced, never
    /// followed, so no other file is truncated or has its mode changed, and a file an older qca left readable is
    /// replaced by an owner-only one.
    /// </summary>
    public static async Task WriteAsync(string path, byte[] bytes, bool overwrite, CancellationToken ct)
    {
        if (!overwrite)
        {
            await using var stream = CreateNew(path);
            await stream.WriteAsync(bytes, ct);
            return;
        }
        var temporary = TemporaryBeside(path);
        try
        {
            await using (var stream = CreateNew(temporary))
                await stream.WriteAsync(bytes, ct);
            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    /// <summary>As <see cref="WriteAsync"/>, synchronously.</summary>
    public static void Write(string path, byte[] bytes, bool overwrite)
    {
        if (!overwrite)
        {
            using var stream = CreateNew(path);
            stream.Write(bytes);
            return;
        }
        var temporary = TemporaryBeside(path);
        try
        {
            using (var stream = CreateNew(temporary))
                stream.Write(bytes);
            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    private static string TemporaryBeside(string path)
    {
        var full = Path.GetFullPath(path);
        return Path.Combine(Path.GetDirectoryName(full)!, "." + Path.GetFileName(full) + ".qca-" + Guid.NewGuid().ToString("N"));
    }

    // CreateNew is O_CREAT|O_EXCL: it fails on any existing entry, a dangling or live symbolic link included.
    private static FileStream CreateNew(string path)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = OwnerOnly;
        return new FileStream(path, options);
    }
}
