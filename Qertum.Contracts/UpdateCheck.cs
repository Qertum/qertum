using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;

namespace Qertum.Services;

/// <summary>What the optional update check knows about newer releases.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<UpdateCheckState>))]
public enum UpdateCheckState
{
    /// <summary>The update check is switched off; nothing is fetched.</summary>
    Disabled,

    /// <summary>The server is a development build, which is never compared with releases.</summary>
    Development,

    /// <summary>The check is on but the release feed has not answered, or its last attempt failed.</summary>
    Unreachable,

    /// <summary>No release newer than the running version was found.</summary>
    UpToDate,

    /// <summary>A release newer than the running version exists.</summary>
    UpdateAvailable
}

/// <summary>
/// Last result of the update check job, a singleton row (Id = 1) written only by the QueueConsumer job.
/// </summary>
public sealed class UpdateCheckStatus
{
    /// <summary>Longest stored error text.</summary>
    public const int MaxErrorLength = 200;

    /// <summary>Longest stored release URL.</summary>
    public const int MaxUrlLength = 500;

    /// <summary>Singleton row identifier; always 1.</summary>
    public int Id { get; set; } = 1;

    /// <summary>Newest release version the feed reported, canonical form.</summary>
    [StringLength(ReleaseVersion.MaxLength)]
    public string? LatestVersion { get; set; }

    /// <summary>Release page of <see cref="LatestVersion"/>; https only, null when the feed's URL failed the check.</summary>
    [StringLength(MaxUrlLength)]
    public string? ReleaseUrl { get; set; }

    /// <summary>When the job last tried the feed (UTC).</summary>
    public DateTime? LastAttemptUtc { get; set; }

    /// <summary>When the feed last answered with a usable release (UTC).</summary>
    public DateTime? LastSuccessUtc { get; set; }

    /// <summary>Short reason the last attempt failed; null after a success.</summary>
    [StringLength(MaxErrorLength)]
    public string? LastError { get; set; }
}

/// <summary>The update check state as reported with the server version.</summary>
/// <param name="State">Computed state against the running version.</param>
/// <param name="LatestVersion">Newest release found, if any.</param>
/// <param name="ReleaseUrl">Release page of <paramref name="LatestVersion"/>, if known.</param>
/// <param name="LastSuccessUtc">When the feed last answered usefully.</param>
/// <param name="LastAttemptUtc">When the feed was last tried.</param>
/// <param name="LastError">Why the last attempt failed, if it did.</param>
public sealed record UpdateCheckInfo(
    UpdateCheckState State,
    string? LatestVersion,
    string? ReleaseUrl,
    DateTime? LastSuccessUtc,
    DateTime? LastAttemptUtc,
    string? LastError);
