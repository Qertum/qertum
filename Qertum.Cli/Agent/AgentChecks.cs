using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Qertum.Services.Deployment;
using Qertum.Services.Deployment.Probe;

namespace Qertum.Cli.Agent;

/// <summary>A target could not be checked; the message is shown to the operator.</summary>
internal sealed class AgentCheckException(string message) : Exception(message);

/// <summary>Finds the certificate in use at a configured target. Reads certificates only, never a private key.</summary>
internal sealed class AgentChecks(AgentConfig config, TimeProvider clock)
{
    private const int MaxFileBytes = 1024 * 1024;
    private const int MaxAddresses = 8;
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);
    private readonly TlsProber _prober = new(clock);

    /// <summary>What is in use at <paramref name="target"/>: one sighting per address an endpoint's name resolves to, else one.</summary>
    /// <exception cref="AgentCheckException">Nothing could be read.</exception>
    public async Task<IReadOnlyList<Sighting>> CheckAsync(AgentTarget target, CancellationToken ct)
    {
        if (target.TryGetEndpoint(out var host, out var port))
            return await EndpointAsync(target, host, port, ct);
        var der = target.File is not null ? ReadFile(target.File) : ReadStore(target.Store!, target.Name!);
        return [new Sighting(target.Label, CertificateMatchData.Sha256Hex(der), Limited(CertificateMatchData.Names(der)),
            CertificateMatchData.NormalizeName(target.Name!), target.Address ?? await OwnAddressAsync(ct), null, Now)];
    }

    private DateTime Now => clock.GetUtcNow().UtcDateTime;

    private static IReadOnlyList<string> Limited(IReadOnlyList<string> names) => [.. names.Take(Services.DeploymentReportRequest.MaxNames)];

    private async Task<IReadOnlyList<Sighting>> EndpointAsync(AgentTarget target, string host, int port, CancellationToken ct)
    {
        IPAddress[] addresses;
        try
        {
            addresses = await Dns.GetHostAddressesAsync(host, ct);
        }
        catch (SocketException)
        {
            throw new AgentCheckException($"the name {host} does not resolve");
        }

        var name = CertificateMatchData.NormalizeName(target.Name ?? host);
        var sni = IPAddress.TryParse(name, out _) ? null : name;
        var found = new List<Sighting>();
        ProbeAttemptFailure? failure = null;
        foreach (var address in addresses.Take(MaxAddresses))
        {
            var attempt = await _prober.ProbeAsync(address, port, sni, Timeout, ct);
            if (attempt.Served is not { } served)
            {
                failure = new ProbeAttemptFailure(attempt.Failure);
                continue;
            }
            var reported = target.Address ?? (IPAddress.IsLoopback(address) ? await OwnAddressAsync(ct) : DestinationAddressRules.Normalize(address).ToString());
            var sighting = new Sighting(target.Label, served.LeafSha256, Limited(served.LeafNames), name, reported, port, Now);
            // localhost is often two addresses of one service: one report.
            if (!found.Any(sighting.SamePlace)) found.Add(sighting);
        }
        return found.Count > 0 ? found : throw new AgentCheckException(failure?.Text ?? $"the name {host} has no address");
    }

    private sealed record ProbeAttemptFailure(Services.ProbeUnreachableReason? Reason)
    {
        public string Text => Reason switch
        {
            Services.ProbeUnreachableReason.Refused => "the connection was refused",
            Services.ProbeUnreachableReason.Timeout => $"no answer within {Timeout.TotalSeconds:0} seconds",
            _ => "the TLS handshake failed"
        };
    }

    /// <summary>
    /// The first certificate of a PEM or DER file. A PEM file is read line by line up to the end of that certificate, and
    /// refused at the first private key, whose lines are never read.
    /// </summary>
    internal static byte[] ReadFile(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (stream.Length > MaxFileBytes) throw new AgentCheckException("the file is larger than 1 MB: not a certificate file");
            if (stream.ReadByte() == 0x30)   // DER; a PKCS#12 file starts the same way and does not load as a certificate
            {
                stream.Position = 0;
                var der = new byte[stream.Length];
                stream.ReadExactly(der);
                using var certificate = X509CertificateLoader.LoadCertificate(der);
                return certificate.RawData;
            }

            stream.Position = 0;
            using var reader = new StreamReader(stream, bufferSize: 128);
            var base64 = new System.Text.StringBuilder();
            var inside = false;
            while (reader.ReadLine() is { } line)
            {
                if (line.Contains("PRIVATE KEY-----", StringComparison.Ordinal))
                    throw new AgentCheckException("the file contains a private key; point the agent at a file with the certificate only");
                if (line.StartsWith("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal)) inside = true;
                else if (inside && line.StartsWith("-----END", StringComparison.Ordinal)) return Convert.FromBase64String(base64.ToString());
                else if (inside) base64.Append(line);
            }
            throw new AgentCheckException("the file contains no certificate");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new AgentCheckException($"the file cannot be read: {ex.Message}");
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            throw new AgentCheckException("the file is not a certificate (PEM or DER)");
        }
    }

    private static byte[] ReadStore(string store, string name)
    {
        var parts = store.Split('/', '\\');
        if (parts.Length != 2 || !Enum.TryParse<StoreLocation>(parts[0], ignoreCase: true, out var location))
            throw new AgentCheckException("the store must be LocalMachine/<name> or CurrentUser/<name>");
        var wanted = CertificateMatchData.NormalizeName(name);
        try
        {
            using var opened = new X509Store(parts[1], location, OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            var all = opened.Certificates;
            try
            {
                return all.Where(c => DeploymentAcknowledgements.NameCovered(wanted, CertificateMatchData.Names(c.RawData)))
                    .OrderByDescending(c => c.NotBefore).FirstOrDefault()?.RawData
                    ?? throw new AgentCheckException($"the store has no certificate for {wanted}");
            }
            finally
            {
                foreach (var certificate in all) certificate.Dispose();
            }
        }
        catch (CryptographicException ex)
        {
            throw new AgentCheckException($"the store cannot be opened: {ex.Message}");
        }
    }

    /// <summary>The address this machine uses towards Qertum (a UDP connect picks the route; nothing is sent).</summary>
    private async Task<string> OwnAddressAsync(CancellationToken ct)
    {
        try
        {
            var next = new Uri(config.Proxy ?? config.ApiUrl);
            var remote = (await Dns.GetHostAddressesAsync(next.IdnHost, ct))[0];
            using var socket = new Socket(remote.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            socket.Connect(remote, 9);
            return DestinationAddressRules.Normalize(((IPEndPoint)socket.LocalEndPoint!).Address).ToString();
        }
        catch (Exception ex) when (ex is SocketException or IndexOutOfRangeException)
        {
            throw new AgentCheckException("this machine's address is not known yet (Qertum's name does not resolve); set address for the target");
        }
    }
}
