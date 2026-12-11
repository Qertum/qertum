using Microsoft.Extensions.Options;
using Qertum.Services.BackgroundJobs;
using Qertum.Services.Notices;

namespace Qertum.QueueConsumer;

internal static class BackgroundJobRegistration
{
    /// <summary>The background job processor, its handlers and the producers that feed it.</summary>
    public static IServiceCollection AddBackgroundJobs(this IServiceCollection services)
    {
        services.AddScoped<IBackgroundJobHandler, CrlRefreshJobHandler>();
        services.AddScoped<IBackgroundJobHandler, AutoRenewalJobHandler>();
        services.AddScoped<IBackgroundJobHandler, LifecycleEventRetentionJobHandler>();
        services.AddScoped<IBackgroundJobHandler, AcmeExpiryCleanupJobHandler>();
        services.AddScoped<IBackgroundJobHandler, BulkOperationJobHandler>();
        services.AddScoped<IBackgroundJobHandler, BulkOperationRetentionJobHandler>();
        services.AddScoped<Qertum.Services.Approvals.ApprovalSweeper>();
        services.AddScoped<IBackgroundJobHandler, ApprovalRetentionJobHandler>();
        services.AddScoped<NoticeSweeper>();
        services.AddScoped<IBackgroundJobHandler, NoticeJobHandler>();
        services.AddScoped<IBackgroundJobHandler, AuditCheckpointJobHandler>();
        services.AddScoped<IBackgroundJobHandler, NotificationDeliveryRetentionJobHandler>();
        // The update check: an admin switch decides whether it runs; the typed client never logs the URL and
        // follows redirects itself (same host, https, once).
        services.AddHttpClient<UpdateCheck.ReleaseFeedClient>(client => client.Timeout = TimeSpan.FromSeconds(10))
            .RemoveAllLoggers()
            .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false });
        services.AddScoped<IBackgroundJobHandler, UpdateCheck.UpdateCheckJobHandler>();
        // The endpoint probe: an admin switch decides whether it runs; the prober connects only to addresses
        // the runner allowed, and the limiter is one budget for every probe job of the process.
        services.AddSingleton(sp => new Qertum.Services.Deployment.Probe.TlsProber(sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton<Qertum.Services.Deployment.Probe.IProbeResolver, Qertum.Services.Deployment.Probe.DnsProbeResolver>();
        services.AddSingleton(sp => new Qertum.Services.Deployment.Probe.ProbeRateLimiter(
            sp.GetRequiredService<IOptions<Qertum.Services.Deployment.Probe.EndpointProbeOptions>>().Value.MaxProbesPerMinute));
        services.AddScoped<Qertum.Services.Deployment.Probe.ProbeRunner>();
        services.AddScoped<IBackgroundJobHandler, EndpointProbeJobHandler>();
        services.AddScoped<IBackgroundJobHandler, EndpointProbeScheduleJobHandler>();
        services.AddHostedService<BackgroundJobProcessor>();
        services.AddHostedService<CrlRefreshScheduler>();
        services.AddIntervalJob(sp => AutoRenewalJobHandler.Schedule(sp.GetRequiredService<IOptions<AutoRenewalOptions>>().Value));
        services.AddIntervalJob(_ => LifecycleEventRetentionJobHandler.Schedule);
        services.AddIntervalJob(sp => AcmeExpiryCleanupJobHandler.Schedule(sp.GetRequiredService<IOptions<AcmeExpiryCleanupOptions>>().Value));
        services.AddIntervalJob(_ => BulkOperationRetentionJobHandler.Schedule);
        services.AddIntervalJob(_ => ApprovalRetentionJobHandler.Schedule);
        services.AddIntervalJob(_ => NotificationDeliveryRetentionJobHandler.Schedule);
        services.AddIntervalJob(sp => NoticeJobHandler.Schedule(sp.GetRequiredService<IOptions<NoticesOptions>>().Value));
        services.AddIntervalJob(sp => UpdateCheck.UpdateCheckJobHandler.Schedule(sp.GetRequiredService<IOptions<UpdateCheck.UpdateCheckOptions>>().Value));
        services.AddIntervalJob(sp => EndpointProbeScheduleJobHandler.Schedule(sp.GetRequiredService<IOptions<Qertum.Services.Deployment.Probe.EndpointProbeOptions>>().Value));
        services.AddIntervalJob(sp => AuditCheckpointJobHandler.Schedule(sp.GetRequiredService<IOptions<Qertum.Services.AuditLogOptions>>().Value.Checkpoint));
        return services;
    }

    // AddHostedService deduplicates by implementation type, so each schedule is its own IHostedService registration.
    private static void AddIntervalJob(this IServiceCollection services, Func<IServiceProvider, IntervalJob> schedule) =>
        services.AddSingleton<IHostedService>(sp => ActivatorUtilities.CreateInstance<IntervalJobScheduler>(sp, schedule(sp)));
}
