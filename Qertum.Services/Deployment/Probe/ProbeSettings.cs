using System.Net;
using System.Text.Json;

namespace Qertum.Services.Deployment.Probe;

/// <summary>
/// The endpoint probe settings as stored in <see cref="CaSettings"/>, parsed. A stored value that no longer parses
/// counts as empty (probes nothing), never as "everything": the settings route refuses such values on save.
/// </summary>
public sealed record ProbeSettings(bool Enabled, IReadOnlyList<IPNetwork> Networks, IReadOnlyList<string> NameSuffixes, IReadOnlyList<int> Ports)
{
    /// <summary>Ports probed when none are stored.</summary>
    public static readonly IReadOnlyList<int> DefaultPorts = [443];

    /// <summary>Most names and ports one list may hold.</summary>
    public const int MaxNames = 50, MaxPorts = 10;

    /// <summary>Parses the probe fields of <paramref name="settings"/>.</summary>
    public static ProbeSettings Read(CaSettings settings)
    {
        var networks = DestinationAddressRules.TryParseNetworks(Strings(settings.ProbeAllowedNetworksJson), out var parsed, out _) ? parsed : [];
        var ports = Ints(settings.ProbePortsJson);
        return new ProbeSettings(settings.ProbeEnabled, networks,
            [.. Strings(settings.ProbeAllowedNamesJson).Select(NormalizeSuffix)],
            ports.Count == 0 ? DefaultPorts : ports);
    }

    /// <summary>
    /// True when <paramref name="name"/> may be probed: <paramref name="suffixes"/> empty, or the name equals a suffix
    /// (without its leading dot) or ends in it at a label boundary. Case-insensitive, trailing dots ignored.
    /// </summary>
    public static bool NameAllowed(string name, IReadOnlyList<string> suffixes)
    {
        if (suffixes.Count == 0) return true;
        var candidate = CertificateMatchData.NormalizeName(name);
        foreach (var raw in suffixes)
        {
            var suffix = NormalizeSuffix(raw);
            if (candidate == suffix || candidate.EndsWith("." + suffix, StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    /// <summary>A name rule as compared: no leading or trailing dot, lowercase.</summary>
    public static string NormalizeSuffix(string suffix) => CertificateMatchData.NormalizeName(suffix).TrimStart('.');

    internal static List<string> Strings(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        try { return JsonSerializer.Deserialize<List<string>>(json) ?? []; }
        catch (JsonException) { return []; }
    }

    internal static List<int> Ints(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        try { return JsonSerializer.Deserialize<List<int>>(json) ?? []; }
        catch (JsonException) { return []; }
    }
}
