namespace Qertum.QueueConsumer;

/// <summary>
/// Section <c>DeploymentTracking</c>: how long deployment observations (ACME validation addresses, EST peers,
/// retrievals) are kept. An address can identify a person's device, so rows are not kept forever.
/// </summary>
public sealed class DeploymentTrackingOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "DeploymentTracking";

    /// <summary>Days after its last sighting that an observation is deleted, 1 to 3650. Default 400 (a year-long certificate plus a margin).</summary>
    public int ObservationRetentionDays { get; set; } = 400;
}
