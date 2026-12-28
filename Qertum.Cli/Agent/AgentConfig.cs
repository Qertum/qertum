using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Qertum.Cli.Agent;

/// <summary>One thing the agent looks at: a TLS endpoint, a certificate file or a Windows certificate store.</summary>
internal sealed record AgentTarget
{
    /// <summary><c>host:port</c> (an IPv6 address in brackets) to open a TLS connection to.</summary>
    public string? Endpoint { get; init; }

    /// <summary>A PEM or DER certificate file, without a private key in it.</summary>
    public string? File { get; init; }

    /// <summary>A Windows certificate store, such as <c>LocalMachine/My</c>; the newest certificate for <see cref="Name"/> counts.</summary>
    public string? Store { get; init; }

    /// <summary>The name the service answers for: sent as SNI and reported. Defaults to the endpoint's host.</summary>
    public string? Name { get; init; }

    /// <summary>The IP address to report. Defaults to the address connected to, or this machine's for a file, a store or a loopback endpoint.</summary>
    public string? Address { get; init; }

    /// <summary>How the target is named in logs and in <c>qca agent status</c>.</summary>
    [JsonIgnore]
    public string Label => Endpoint is not null
        ? Name is null ? Endpoint : $"{Endpoint} ({Name})"
        : $"{File ?? Store} ({Name})";

    /// <summary>Host and port of <see cref="Endpoint"/>; false when it is not <c>host:port</c>.</summary>
    public bool TryGetEndpoint(out string host, out int port)
    {
        (host, port) = ("", 0);
        if (Endpoint is null || Endpoint.IndexOfAny(['/', '@', '?', '#']) >= 0
            || !Uri.TryCreate("tls://" + Endpoint, UriKind.Absolute, out var uri) || uri.Port is < 1 or > 65535)
            return false;
        (host, port) = (uri.HostNameType == UriHostNameType.IPv6 ? uri.Host.Trim('[', ']') : uri.Host, uri.Port);
        return host.Length > 0;
    }
}

/// <summary>
/// The agent's configuration file. Everything the agent contacts or reads is in it: the server never supplies a host,
/// port, path or command.
/// </summary>
internal sealed record AgentConfig
{
    public const int MaxTargets = 500;

    /// <summary>Qertum API address.</summary>
    public string ApiUrl { get; init; } = "";

    /// <summary>Address of the identity provider that issues the agent's token.</summary>
    public string IdentityUrl { get; init; } = "";

    /// <summary>The agent's own client (client credentials), with <c>deployments.report</c> only.</summary>
    public string ClientId { get; init; } = "";

    /// <summary>File holding the client secret; relative to the configuration file.</summary>
    public string ClientSecretFile { get; init; } = "";

    /// <summary>Scope of the token request.</summary>
    public string Scope { get; init; } = "qertum-api";

    /// <summary>HTTP proxy for the calls to Qertum; without it the <c>HTTPS_PROXY</c> variables apply.</summary>
    public string? Proxy { get; init; }

    /// <summary>Minutes between checks.</summary>
    public int IntervalMinutes { get; init; } = 60;

    /// <summary>Where the agent keeps its queue and last results.</summary>
    public string? StateDirectory { get; init; }

    /// <summary>What to look at.</summary>
    public IReadOnlyList<AgentTarget> Targets { get; init; } = [];

    private static string MachineFolder => OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Qertum") : "/etc/qertum";

    /// <summary>The file used without <c>--config</c>.</summary>
    public static string DefaultPath => Path.Combine(MachineFolder, "agent.json");

    internal static string DefaultStateDirectory => OperatingSystem.IsWindows()
        ? Path.Combine(MachineFolder, "agent-state") : "/var/lib/qertum-agent";

    /// <summary>Reads and checks <paramref name="path"/>; paths in the result are absolute.</summary>
    /// <exception cref="AgentConfigException">It cannot be read, or a value is wrong; the message lists every problem.</exception>
    public static AgentConfig Load(string path)
    {
        AgentConfig? config;
        try
        {
            config = JsonSerializer.Deserialize(System.IO.File.ReadAllBytes(path), AgentJsonContext.Default.AgentConfig);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            throw new AgentConfigException($"cannot read {path}: {ex.Message}");
        }

        var problems = config is null ? ["the file is empty"] : config.Problems();
        if (problems.Count > 0)
            throw new AgentConfigException($"{path} is not valid:\n  " + string.Join("\n  ", problems));
        var folder = Path.GetDirectoryName(Path.GetFullPath(path))!;
        return config! with
        {
            ClientSecretFile = Path.GetFullPath(config.ClientSecretFile, folder),
            StateDirectory = Path.GetFullPath(config.StateDirectory ?? DefaultStateDirectory, folder),
            Targets = [.. config.Targets.Select(t => t.File is null ? t : t with { File = Path.GetFullPath(t.File, folder) })]
        };
    }

    /// <summary>
    /// True for https, and for http to this machine only (a test server): the agent sends its secret and token there.
    /// </summary>
    public static bool IsAllowedUrl(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.UserInfo.Length == 0
        && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback);

    internal List<string> Problems()
    {
        var problems = new List<string>();
        if (!IsAllowedUrl(ApiUrl)) problems.Add("apiUrl must be an https address");
        if (!IsAllowedUrl(IdentityUrl)) problems.Add("identityUrl must be an https address");
        if (string.IsNullOrWhiteSpace(ClientId)) problems.Add("clientId is missing");
        if (string.IsNullOrWhiteSpace(ClientSecretFile)) problems.Add("clientSecretFile is missing");
        if (IntervalMinutes is < 5 or > 1440) problems.Add("intervalMinutes must be 5 to 1440");
        if (Proxy is not null && !(Uri.TryCreate(Proxy, UriKind.Absolute, out var proxy) && proxy.Scheme is "http" or "https"))
            problems.Add("proxy must be an http or https address");
        if (Targets.Count is 0 or > MaxTargets) problems.Add($"targets must list 1 to {MaxTargets} entries");

        for (var i = 0; i < Targets.Count; i++)
        {
            var target = Targets[i];
            var at = $"targets[{i}]";
            if (new[] { target.Endpoint, target.File, target.Store }.Count(v => !string.IsNullOrWhiteSpace(v)) != 1)
                problems.Add($"{at} needs exactly one of endpoint, file and store");
            else if (target.Endpoint is not null && !target.TryGetEndpoint(out _, out _))
                problems.Add($"{at}.endpoint must be host:port");
            else if (target.Endpoint is null && string.IsNullOrWhiteSpace(target.Name))
                problems.Add($"{at}.name is missing (the name the service answers for)");
            else if (target.Store is not null && !OperatingSystem.IsWindows())
                problems.Add($"{at}.store works on Windows only; use endpoint or file");
            if (target.Name is { } name && (name.Contains('*') || name.Any(c => char.IsControl(c) || char.IsWhiteSpace(c))))
                problems.Add($"{at}.name must be one name without wildcards");
            if (target.Address is { } address && !IPAddress.TryParse(address, out _)) problems.Add($"{at}.address must be an IP address");
        }

        // Reports are kept per name, address and port: two files under one name would overwrite each other.
        foreach (var twice in Targets.Where(t => t.Endpoint is null).GroupBy(t => (t.Name?.ToLowerInvariant(), t.Address)).Where(g => g.Count() > 1))
            problems.Add($"two file or store targets have the name {twice.Key.Item1}; give each its own name");
        return problems;
    }
}

/// <summary>The configuration cannot be used; the message says why.</summary>
internal sealed class AgentConfigException(string message) : Exception(message);

/// <summary>Source-generated metadata for the agent's files (camelCase). An unknown key in the configuration is an error, so a typo is not silently ignored.</summary>
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, WriteIndented = true, AllowTrailingCommas = true,
    ReadCommentHandling = JsonCommentHandling.Skip, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(AgentConfig))]
[JsonSerializable(typeof(AgentState))]
internal sealed partial class AgentJsonContext : JsonSerializerContext;
