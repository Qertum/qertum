using System.Net;

namespace Qertum.Services.Deployment.Probe;

/// <summary>Resolves a probed name to addresses. The probe evaluates and connects to each address itself.</summary>
public interface IProbeResolver
{
    /// <summary>The name's addresses, empty when it does not resolve within <paramref name="timeout"/>.</summary>
    Task<IReadOnlyList<IPAddress>> ResolveAsync(string name, TimeSpan timeout, CancellationToken ct);
}

/// <summary>The system resolver (<see cref="Dns.GetHostAddressesAsync(string, CancellationToken)"/>).</summary>
public sealed class DnsProbeResolver : IProbeResolver
{
    /// <inheritdoc />
    public async Task<IReadOnlyList<IPAddress>> ResolveAsync(string name, TimeSpan timeout, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(timeout);
        try
        {
            return await Dns.GetHostAddressesAsync(name, deadline.Token);
        }
        catch (Exception e) when (e is System.Net.Sockets.SocketException or ArgumentException
                                       || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return [];
        }
    }
}
