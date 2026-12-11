namespace Qertum.Services.Deployment.Probe;

/// <summary>
/// Section <c>DeploymentTracking:Probe</c>: how often and how hard the endpoint probe runs (QueueConsumer). Whether it
/// runs at all, and where it may connect, are admin settings in the database (<c>PUT /v1/settings/probe</c>).
/// </summary>
public sealed class EndpointProbeOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "DeploymentTracking:Probe";

    /// <summary>Hours between two probes of one certificate, 1 to 720. Default 24.</summary>
    public int IntervalHours { get; set; } = 24;

    /// <summary>Minutes between two scheduler passes that queue due certificates, 1 to 1440. Default 15.</summary>
    public int CheckIntervalMinutes { get; set; } = 15;

    /// <summary>Connections one probe job opens at once, 1 to 32. Default 4.</summary>
    public int MaxConcurrency { get; set; } = 4;

    /// <summary>Seconds each DNS lookup, and each connect plus handshake, may take, 1 to 60. Default 5.</summary>
    public int ConnectTimeoutSeconds { get; set; } = 5;

    /// <summary>Connections per minute across every probe job of the process, 1 to 6000. Default 60.</summary>
    public int MaxProbesPerMinute { get; set; } = 60;

    /// <summary>The first problem with <paramref name="o"/>, or null when every value is in range.</summary>
    public static string? Problem(EndpointProbeOptions o) =>
        o.IntervalHours is < 1 or > 720 ? "DeploymentTracking:Probe:IntervalHours must be between 1 and 720."
        : o.CheckIntervalMinutes is < 1 or > 1440 ? "DeploymentTracking:Probe:CheckIntervalMinutes must be between 1 and 1440."
        : o.MaxConcurrency is < 1 or > 32 ? "DeploymentTracking:Probe:MaxConcurrency must be between 1 and 32."
        : o.ConnectTimeoutSeconds is < 1 or > 60 ? "DeploymentTracking:Probe:ConnectTimeoutSeconds must be between 1 and 60."
        : o.MaxProbesPerMinute is < 1 or > 6000 ? "DeploymentTracking:Probe:MaxProbesPerMinute must be between 1 and 6000."
        : null;
}
