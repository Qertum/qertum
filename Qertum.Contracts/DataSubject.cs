using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;

namespace Qertum.Services;

/// <summary>
/// Who a data-subject export or erasure is about. At least one field; each is matched exactly (name and email ignore
/// case, the subject is ordinal, an address is compared in its normalized form).
/// </summary>
/// <param name="Name">A display or user name as recorded (requester, note author, approver, audit actor, EST user).</param>
/// <param name="Subject">An identity provider subject (<c>sub</c>).</param>
/// <param name="Email">An email address (certificate contact, notification recipient, ACME contact).</param>
/// <param name="Address">An IP address (deployment observations, probe targets, ACME validation).</param>
public sealed record DataSubjectQuery(string? Name = null, string? Subject = null, string? Email = null, string? Address = null);

/// <summary>One stored value that matched a <see cref="DataSubjectQuery"/>.</summary>
/// <param name="Store">Where it is kept, for example <c>CertificateRequests</c>.</param>
/// <param name="RecordId">The row's id.</param>
/// <param name="Field">The field holding the value.</param>
/// <param name="Value">The value as stored.</param>
/// <param name="Context">What the row is about: the certificate's common name, the subscription or the action.</param>
/// <param name="AtUtc">When the row was written or last seen, when known.</param>
/// <param name="Erasable">True when an erasure removes or clears it.</param>
/// <param name="KeptReason">Why an erasure keeps it; null when erasable.</param>
public sealed record DataSubjectRecord(string Store, string RecordId, string Field, string? Value, string? Context,
    DateTime? AtUtc, bool Erasable, string? KeptReason);

/// <summary>Everything the CA database holds for a <see cref="DataSubjectQuery"/>, and what it cannot see.</summary>
/// <param name="GeneratedAtUtc">When the report was built.</param>
/// <param name="Records">The matching values, at most <see cref="MaxRecords"/>.</param>
/// <param name="Truncated">True when more than <see cref="MaxRecords"/> matched.</param>
/// <param name="NotCovered">Places that may hold the person's data but are outside the CA database.</param>
public sealed record DataSubjectReport(DateTime GeneratedAtUtc, IReadOnlyList<DataSubjectRecord> Records, bool Truncated,
    IReadOnlyList<string> NotCovered)
{
    /// <summary>The most records one report lists.</summary>
    public const int MaxRecords = 5000;
}

/// <summary>State of a <see cref="DataSubjectErasure"/>.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<DataSubjectErasureStatus>))]
public enum DataSubjectErasureStatus
{
    /// <summary>Created with its preview, waiting to be executed.</summary>
    Pending,

    /// <summary>Executed; the query values are gone and only counts remain.</summary>
    Executed,

    /// <summary>Not executed in time; the query values are gone.</summary>
    Expired
}

/// <summary>
/// A data-subject erasure: created with a preview, then executed (on the step-up and two-person approval tables).
/// The query is stored only while pending.
/// </summary>
public sealed class DataSubjectErasure
{
    /// <summary>How long a pending erasure can be executed.</summary>
    public static readonly TimeSpan PendingLifetime = TimeSpan.FromHours(24);

    /// <summary>Row id.</summary>
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>The query as JSON while pending; null once executed or expired.</summary>
    [JsonIgnore]
    [StringLength(2048)]
    public string? QueryJson { get; set; }

    /// <summary>State.</summary>
    public DataSubjectErasureStatus Status { get; set; }

    /// <summary>Who created it (mapped name).</summary>
    [StringLength(256)]
    public string CreatedBy { get; set; } = string.Empty;

    /// <summary>When it was created.</summary>
    public DateTime CreatedAtUtc { get; set; }

    /// <summary>Who executed it.</summary>
    [StringLength(256)]
    public string? ExecutedBy { get; set; }

    /// <summary>When it was executed or expired.</summary>
    public DateTime? FinishedAtUtc { get; set; }

    /// <summary>Records removed or cleared per store, as JSON, once executed.</summary>
    [StringLength(2048)]
    public string? ErasedJson { get; set; }

    /// <summary>Matching records an erasure keeps, once executed.</summary>
    public int KeptCount { get; set; }
}

/// <summary>A created erasure with its preview.</summary>
/// <param name="Id">The erasure to execute.</param>
/// <param name="Preview">What it would erase and keep, as of now.</param>
public sealed record DataSubjectErasureCreated(Guid Id, DataSubjectReport Preview);

/// <summary>What an executed erasure did.</summary>
/// <param name="Id">The erasure.</param>
/// <param name="Erased">Records removed or cleared, per store.</param>
/// <param name="KeptCount">Matching records kept (their reasons are in the preview).</param>
public sealed record DataSubjectErasureResult(Guid Id, IReadOnlyDictionary<string, int> Erased, int KeptCount);
