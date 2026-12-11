using System.Text.Json;
using Microsoft.Extensions.Options;
using Qertum.Services;
using Qertum.Services.BackgroundJobs;
using Qertum.Services.Deployment.Probe;

namespace Qertum.QueueConsumer;

/// <summary>
/// Runs <see cref="WellKnownJobTypes.EndpointProbe"/>: one <see cref="ProbeRunner"/> pass for the payload's request,
/// within a budget below <c>BackgroundJobs:ProcessingTimeoutMinutes</c> so a slow run is never recovered as stale.
/// </summary>
internal sealed class EndpointProbeJobHandler(
    ProbeRunner runner,
    IOptions<EndpointProbeOptions> options,
    IOptions<BackgroundJobOptions> jobOptions,
    TimeProvider timeProvider) : IBackgroundJobHandler
{
    /// <summary>The concurrency key of a request's probe job: a second request while one is queued does nothing.</summary>
    public static string KeyFor(CertificateRequestId id) => ProbeReports.JobKey(id);

    /// <summary>The run's budget: at most 20 minutes, and at least 5 minutes under the processing timeout (at least 1).</summary>
    public static TimeSpan Budget(int processingTimeoutMinutes) =>
        TimeSpan.FromMinutes(Math.Max(1, Math.Min(20, processingTimeoutMinutes - 5)));

    public string JobType => WellKnownJobTypes.EndpointProbe;

    public async Task<string?> HandleAsync(BackgroundJob job, CancellationToken cancellationToken)
    {
        if (job.PayloadJson is null
            || JsonDocument.Parse(job.PayloadJson).RootElement is not { ValueKind: JsonValueKind.Object } root
            || !root.TryGetProperty("requestId", out var raw) || !Guid.TryParse(raw.GetString(), out var requestId))
            return "skipped: no request id";

        var deadline = timeProvider.GetUtcNow().UtcDateTime + Budget(jobOptions.Value.ProcessingTimeoutMinutes);
        var summary = await runner.RunAsync(new CertificateRequestId(requestId), options.Value, deadline, cancellationToken);
        return summary.ToString();
    }
}
