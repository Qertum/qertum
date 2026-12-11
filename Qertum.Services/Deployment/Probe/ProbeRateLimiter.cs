using System.Threading.RateLimiting;

namespace Qertum.Services.Deployment.Probe;

/// <summary>One limit on probe connections per minute, shared by every probe job of the process (a singleton).</summary>
public sealed class ProbeRateLimiter(int maxPerMinute) : IDisposable
{
    private readonly TokenBucketRateLimiter limiter = new(new TokenBucketRateLimiterOptions
    {
        TokenLimit = maxPerMinute,
        TokensPerPeriod = maxPerMinute,
        ReplenishmentPeriod = TimeSpan.FromMinutes(1),
        QueueLimit = int.MaxValue,
        QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
        AutoReplenishment = true,
    });

    /// <summary>Waits for one connection's share of the limit.</summary>
    public async Task WaitAsync(CancellationToken ct)
    {
        using var lease = await limiter.AcquireAsync(1, ct);
    }

    /// <inheritdoc />
    public void Dispose() => limiter.Dispose();
}
