using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Qertum.Services.Deployment.Probe;

/// <summary>One probe: what was served, or why nothing was, and how long it took.</summary>
public sealed record ProbeAttempt(ServedCertificate? Served, ProbeUnreachableReason? Failure, TimeSpan Duration);

/// <summary>
/// Opens a TLS connection to an address the caller has already allowed, reads the served leaf and chain, and closes.
/// It takes an <see cref="IPAddress"/>, never a name, so nothing resolves between the allowlist decision and the
/// connection (DNS rebinding). No trust decision, no revocation check, no HTTP request.
/// </summary>
public sealed class TlsProber(TimeProvider timeProvider)
{
    /// <summary>Probes <paramref name="address"/>:<paramref name="port"/> with SNI <paramref name="sni"/> (null: none, for an IP name).</summary>
    public async Task<ProbeAttempt> ProbeAsync(IPAddress address, int port, string? sni, TimeSpan timeout, CancellationToken ct)
    {
        var started = timeProvider.GetTimestamp();
        ServedCertificate? served = null;
        using var deadline = new CancellationTokenSource(timeout, timeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, deadline.Token);
        ProbeUnreachableReason? failure = null;
        try
        {
            using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            await socket.ConnectAsync(new IPEndPoint(address, port), linked.Token);
            await using var ssl = new SslStream(new NetworkStream(socket, ownsSocket: false), leaveInnerStreamOpen: false,
                (_, certificate, chain, _) =>
                {
                    if (certificate is not null)
                    {
                        // ExtraStore holds what the peer sent after its leaf, in the order sent.
                        var sent = chain?.ChainPolicy.ExtraStore.Cast<X509Certificate2>()
                            .Where(c => !c.RawData.AsSpan().SequenceEqual(certificate.GetRawCertData()))
                            .Select(c => CertificateMatchData.Sha256Hex(c.RawData)).ToList() ?? [];
                        served = new ServedCertificate(CertificateMatchData.Sha256Hex(certificate.GetRawCertData()), sent)
                        {
                            LeafNames = CertificateMatchData.Names(certificate.GetRawCertData())
                        };
                    }
                    return true; // capture only: the probe reports, it does not trust
                });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = sni ?? string.Empty,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            }, linked.Token);
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested && !ct.IsCancellationRequested)
        {
            failure = served is null ? ProbeUnreachableReason.Timeout : null;
        }
        catch (SocketException e) when (e.SocketErrorCode is SocketError.ConnectionRefused or SocketError.ConnectionReset)
        {
            failure = ProbeUnreachableReason.Refused;
        }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.TimedOut)
        {
            failure = ProbeUnreachableReason.Timeout;
        }
        catch (SocketException)
        {
            failure = ProbeUnreachableReason.Refused;
        }
        catch (Exception e) when (e is AuthenticationException or IOException)
        {
            // The certificate may already be captured when the handshake failed after it (an unsupported cipher, for example).
            failure = served is null ? ProbeUnreachableReason.TlsFailed : null;
        }

        var duration = timeProvider.GetElapsedTime(started);
        return new ProbeAttempt(failure is null ? served : null, failure ?? (served is null ? ProbeUnreachableReason.TlsFailed : null), duration);
    }
}
