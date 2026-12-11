using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Qertum.Tests.Deployment;

/// <summary>
/// A loopback TLS endpoint for probe tests: serves a leaf (with its intermediates), or accepts TCP and stays silent.
/// Counts accepts and records the SNI each handshake asked for.
/// </summary>
internal sealed class TestTlsEndpoint : IAsyncDisposable
{
    private readonly TcpListener listener;
    private readonly SslStreamCertificateContext? context;
    private readonly CancellationTokenSource stop = new();
    private readonly Task loop;
    private readonly List<Socket> held = [];
    private int accepts;

    public int Port { get; }
    public int Accepts => Volatile.Read(ref accepts);
    public List<string> SniSeen { get; } = [];
    public List<IPAddress> LocalAddressesSeen { get; } = [];

    private TestTlsEndpoint(X509Certificate2? leafWithKey, X509Certificate2Collection? intermediates)
    {
        if (leafWithKey is not null)
            context = SslStreamCertificateContext.Create(leafWithKey, intermediates ?? [], offline: true);
        listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        loop = Task.Run(AcceptLoopAsync);
    }

    /// <summary>Serves <paramref name="leafWithKey"/> and sends <paramref name="intermediates"/> as its chain.</summary>
    public static TestTlsEndpoint Serving(X509Certificate2 leafWithKey, X509Certificate2Collection? intermediates = null) =>
        new(leafWithKey, intermediates);

    /// <summary>Accepts TCP and never answers the TLS handshake.</summary>
    public static TestTlsEndpoint Silent() => new(null, null);

    /// <summary>A port on loopback where nothing listens.</summary>
    public static int ClosedPort()
    {
        using var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    private async Task AcceptLoopAsync()
    {
        while (!stop.IsCancellationRequested)
        {
            Socket socket;
            try { socket = await listener.AcceptSocketAsync(stop.Token); }
            catch (Exception) { return; }
            Interlocked.Increment(ref accepts);
            lock (LocalAddressesSeen) LocalAddressesSeen.Add(((IPEndPoint)socket.LocalEndPoint!).Address);
            if (context is null)
            {
                lock (held) held.Add(socket); // silent: keep it open, say nothing
                continue;
            }
            _ = Task.Run(async () =>
            {
                await using var ssl = new SslStream(new NetworkStream(socket, ownsSocket: true));
                try
                {
                    // The options callback keeps the certificate context, so the intermediates are sent; a
                    // certificate-selection callback would send the bare leaf.
                    await ssl.AuthenticateAsServerAsync((_, hello, _, _) =>
                    {
                        lock (SniSeen) SniSeen.Add(hello.ServerName ?? string.Empty);
                        return ValueTask.FromResult(new SslServerAuthenticationOptions { ServerCertificateContext = context });
                    }, null, stop.Token);
                }
                catch (Exception)
                {
                    // The prober closes right after the handshake; nothing to do here.
                }
            });
        }
    }

    private int disposed;

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) == 1) return;
        await stop.CancelAsync();
        listener.Stop();
        try { await loop; } catch (Exception) { }
        lock (held) foreach (var s in held) s.Dispose();
        stop.Dispose();
    }

    /// <summary>A root, an intermediate it signed, and a TLS server leaf for <paramref name="dnsName"/> with its key.</summary>
    public static (X509Certificate2 Root, X509Certificate2 Intermediate, X509Certificate2 LeafWithKey) Chain(string dnsName)
    {
        var now = DateTimeOffset.UtcNow;
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootReq = new CertificateRequest("CN=Probe Test Root", rootKey, HashAlgorithmName.SHA256);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var root = rootReq.CreateSelfSigned(now.AddDays(-1), now.AddYears(1));

        using var intKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var intReq = new CertificateRequest("CN=Probe Test Intermediate", intKey, HashAlgorithmName.SHA256);
        intReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        intReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var intermediatePublic = intReq.Create(root, now.AddDays(-1), now.AddMonths(6), [1, 2, 3]);
        using var intermediate = intermediatePublic.CopyWithPrivateKey(intKey);

        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafReq = new CertificateRequest($"CN={dnsName}", leafKey, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(dnsName);
        leafReq.CertificateExtensions.Add(san.Build());
        leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        using var leafPublic = leafReq.Create(intermediate, now.AddDays(-1), now.AddMonths(1), [4, 5, 6]);
        using var leafEphemeral = leafPublic.CopyWithPrivateKey(leafKey);
        // A persisted key, so every platform's TLS stack can use it.
        var leaf = X509CertificateLoader.LoadPkcs12(leafEphemeral.Export(X509ContentType.Pfx), null);
        return (X509CertificateLoader.LoadCertificate(root.RawData), X509CertificateLoader.LoadCertificate(intermediatePublic.RawData), leaf);
    }
}
