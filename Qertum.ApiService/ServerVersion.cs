using System.Reflection;
using System.Text.RegularExpressions;
using Qertum.Services;

namespace Qertum.ApiService;

/// <summary>Reads the server's build identity and embedded release notes.</summary>
public static partial class ServerVersion
{
    /// <summary>Returns the identity of this API assembly.</summary>
    public static ServerVersionResponse Current()
    {
        var assembly = typeof(ServerVersion).Assembly;
        var information = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        var isRelease = assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .Any(a => a.Key == "QertumReleaseBuild" && a.Value == "true");
        return FromMetadata(information, isRelease, version =>
        {
            using var stream = assembly.GetManifestResourceStream($"Qertum.ReleaseNotes.{version}.md");
            if (stream is null) return null;
            using var reader = new StreamReader(stream);
            return reader.ReadToEnd();
        });
    }

    /// <summary>Parses build metadata and selects notes for the exact release.</summary>
    public static ServerVersionResponse FromMetadata(string? information, bool isRelease, Func<string, string?> readNotes)
    {
        var parts = (information ?? "").Split('+', 2);
        var commit = parts.Length == 2 && parts[1].Length > 0 ? parts[1] : null;
        if (!isRelease) return new("dev", commit, null);
        if (!ReleaseVersion().IsMatch(parts[0]) || string.IsNullOrWhiteSpace(commit))
            throw new InvalidOperationException("Release build metadata is missing or invalid.");
        var notes = readNotes(parts[0]);
        if (string.IsNullOrWhiteSpace(notes) || notes.Length > 262144 ||
            !notes.Split('\n').Any(line => line.TrimEnd('\r') == $"## Qertum {parts[0]}"))
            throw new InvalidOperationException("Release notes are missing, mismatched, or too large.");
        return new(parts[0], commit, notes);
    }

    [GeneratedRegex(@"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")]
    private static partial Regex ReleaseVersion();
}
