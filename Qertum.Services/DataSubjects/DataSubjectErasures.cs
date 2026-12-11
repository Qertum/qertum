using System.Globalization;
using System.Net;
using System.Text.Json;
using FluentValidation;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Qertum.Services.Approvals;

namespace Qertum.Services.DataSubjects;

/// <summary>The outcome of executing a <see cref="DataSubjectErasure"/>.</summary>
public enum DataSubjectErasureOutcome
{
    /// <summary>The erasable records are gone.</summary>
    Executed,

    /// <summary>No such erasure.</summary>
    NotFound,

    /// <summary>Already executed or expired.</summary>
    NotPending,

    /// <summary>Older than <see cref="DataSubjectErasure.PendingLifetime"/>; now expired and its query cleared.</summary>
    Expired
}

/// <summary>
/// Data-subject erasures: create (stores the query, returns the preview), execute (one transaction, once), read and
/// sweep. The query values exist only while an erasure is pending; audit entries carry which fields were given and the
/// counts, never the values (an audit line cannot be erased).
/// </summary>
public sealed class DataSubjectErasures(
    CertificateRequestDbContext db,
    DataSubjectService subjects,
    IAuditLogService auditLog,
    IOptions<ApprovalOptions> approvalOptions,
    TimeProvider? timeProvider = null)
{
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

    /// <summary>Which query fields were given, for audit text: never the values.</summary>
    public static string FieldsOf(DataSubjectQuery query) => string.Join(", ", new[]
    {
        string.IsNullOrWhiteSpace(query.Name) ? null : "name",
        string.IsNullOrWhiteSpace(query.Subject) ? null : "subject",
        string.IsNullOrWhiteSpace(query.Email) ? null : "email",
        string.IsNullOrWhiteSpace(query.Address) ? null : "address"
    }.OfType<string>());

    /// <summary>Stores a pending erasure for <paramref name="query"/> and returns it with its preview.</summary>
    public async Task<DataSubjectErasureCreated> CreateAsync(DataSubjectQuery query, string performedBy, CancellationToken ct = default)
    {
        var preview = await subjects.ExportAsync(query, ct);
        var erasure = new DataSubjectErasure
        {
            QueryJson = JsonSerializer.Serialize(query, DataSubjectJson.Default.DataSubjectQuery),
            Status = DataSubjectErasureStatus.Pending, CreatedBy = performedBy, CreatedAtUtc = clock.GetUtcNow().UtcDateTime
        };
        db.DataSubjectErasures.Add(erasure);
        await db.SaveChangesAsync(ct);
        await auditLog.LogAsync("DataSubjectErasureCreated", performedBy, detail: string.Create(CultureInfo.InvariantCulture,
            $"erasure {erasure.Id}; fields: {FieldsOf(query)}; erasable {preview.Records.Count(r => r.Erasable)}, kept {preview.Records.Count(r => !r.Erasable)}"), cancellationToken: ct);
        return new DataSubjectErasureCreated(erasure.Id, preview);
    }

    /// <summary>The erasure, or null. Its query is never serialized.</summary>
    public Task<DataSubjectErasure?> GetAsync(Guid id, CancellationToken ct = default) =>
        db.DataSubjectErasures.AsNoTracking().FirstOrDefaultAsync(e => e.Id == id, ct);

    /// <summary>
    /// Executes a pending erasure once: the erasable records go in one transaction with the claim, the query is
    /// cleared and the counts kept. Audited <c>DataSubjectErased</c>.
    /// </summary>
    public async Task<(DataSubjectErasureOutcome Outcome, DataSubjectErasureResult? Result)> ExecuteAsync(Guid id, string performedBy,
        CancellationToken ct = default)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        var erasure = await db.DataSubjectErasures.AsNoTracking().FirstOrDefaultAsync(e => e.Id == id, ct);
        if (erasure is null) return (DataSubjectErasureOutcome.NotFound, null);
        if (erasure.Status != DataSubjectErasureStatus.Pending || erasure.QueryJson is null) return (DataSubjectErasureOutcome.NotPending, null);
        if (now - erasure.CreatedAtUtc > DataSubjectErasure.PendingLifetime)
        {
            await ExpireAsync(e => e.Id == id, now, ct);
            return (DataSubjectErasureOutcome.Expired, null);
        }

        var query = JsonSerializer.Deserialize(erasure.QueryJson, DataSubjectJson.Default.DataSubjectQuery)!;
        var kept = (await subjects.ExportAsync(query, ct)).Records.Count(r => !r.Erasable);
        var erased = await subjects.EraseAsync(query, ct, async token =>
            await db.DataSubjectErasures
                .Where(e => e.Id == id && e.Status == DataSubjectErasureStatus.Pending)
                .ExecuteUpdateAsync(set => set
                    .SetProperty(e => e.Status, DataSubjectErasureStatus.Executed)
                    .SetProperty(e => e.QueryJson, (string?)null)
                    .SetProperty(e => e.ExecutedBy, performedBy)
                    .SetProperty(e => e.FinishedAtUtc, now)
                    .SetProperty(e => e.KeptCount, kept), token) == 1);
        if (erased is null) return (DataSubjectErasureOutcome.NotPending, null);

        var counts = new Dictionary<string, int>(erased, StringComparer.Ordinal);
        await db.DataSubjectErasures.Where(e => e.Id == id)
            .ExecuteUpdateAsync(set => set.SetProperty(e => e.ErasedJson, JsonSerializer.Serialize(counts, DataSubjectJson.Default.DictionaryStringInt32)), ct);
        await auditLog.LogAsync("DataSubjectErased", performedBy, detail: string.Create(CultureInfo.InvariantCulture,
            $"erasure {id}; {string.Join(", ", counts.Select(c => $"{c.Key}={c.Value}"))}; kept {kept}"), cancellationToken: ct);
        return (DataSubjectErasureOutcome.Executed, new DataSubjectErasureResult(id, counts, kept));
    }

    /// <summary>Expires pending erasures past their lifetime and deletes finished ones past <c>Approvals:RetentionDays</c>.</summary>
    public async Task<(int Expired, int Deleted)> SweepAsync(CancellationToken ct = default)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        var staleBefore = now - DataSubjectErasure.PendingLifetime;
        var expired = await ExpireAsync(e => e.CreatedAtUtc < staleBefore, now, ct);
        var deleteBefore = now.AddDays(-approvalOptions.Value.RetentionDays);
        var deleted = await db.DataSubjectErasures
            .Where(e => e.Status != DataSubjectErasureStatus.Pending && e.FinishedAtUtc < deleteBefore)
            .ExecuteDeleteAsync(ct);
        return (expired, deleted);
    }

    private Task<int> ExpireAsync(System.Linq.Expressions.Expression<Func<DataSubjectErasure, bool>> which, DateTime now, CancellationToken ct) =>
        db.DataSubjectErasures.Where(e => e.Status == DataSubjectErasureStatus.Pending).Where(which)
            .ExecuteUpdateAsync(set => set
                .SetProperty(e => e.Status, DataSubjectErasureStatus.Expired)
                .SetProperty(e => e.QueryJson, (string?)null)
                .SetProperty(e => e.FinishedAtUtc, now), ct);
}

/// <summary>A query names at least one field; each at most 256 characters; an address parses as an IP address.</summary>
public sealed class DataSubjectQueryValidator : AbstractValidator<DataSubjectQuery>
{
    /// <summary>Longest accepted value.</summary>
    public const int MaxLength = 256;

    /// <summary>Builds the rules.</summary>
    public DataSubjectQueryValidator()
    {
        RuleFor(q => q).Must(q => !string.IsNullOrWhiteSpace(q.Name) || !string.IsNullOrWhiteSpace(q.Subject)
                                  || !string.IsNullOrWhiteSpace(q.Email) || !string.IsNullOrWhiteSpace(q.Address))
            .WithName("query").WithMessage("Give at least one of name, subject, email or address.");
        RuleFor(q => q.Name).MaximumLength(MaxLength);
        RuleFor(q => q.Subject).MaximumLength(MaxLength);
        RuleFor(q => q.Email).MaximumLength(MaxLength);
        RuleFor(q => q.Address).Must(a => string.IsNullOrWhiteSpace(a) || IPAddress.TryParse(a.Trim(), out _))
            .WithMessage("The address must be an IPv4 or IPv6 address.");
    }
}
