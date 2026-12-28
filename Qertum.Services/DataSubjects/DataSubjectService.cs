using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;

namespace Qertum.Services.DataSubjects;

/// <summary>
/// Finds every value the CA database holds for one person (GDPR Art. 15) and erases the ones that can go (Art. 17).
/// Matching is exact: name and email ignore case, the subject is ordinal, an address is compared normalized. Records
/// a CA must keep (issued certificates, the audit trail, approvals, bulk operations, notes, EST credentials) are
/// reported with the reason they stay. Never reads a key column.
/// </summary>
public sealed class DataSubjectService(CertificateRequestDbContext db, TimeProvider? timeProvider = null)
{
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

    /// <summary>Stores an erasure changes, in report order; every key is present in an erasure's result.</summary>
    public static readonly IReadOnlyList<string> ErasableStores =
    [
        "CertificateRequests", "NotificationTargets", "NotificationDeliveries", "AcmeAccounts",
        "DeploymentObservations", "DeploymentReports", "ProbeTargets", "AcmeChallenges"
    ];

    /// <summary>Places outside the CA database that may hold the person's data; listed in every report.</summary>
    public static readonly IReadOnlyList<string> NotCovered =
    [
        "Users of the built-in identity service (identity service page /Admin/Users) or of your external identity provider.",
        "Audit log files ({data}/audit-logs) beyond the lifecycle-event copy listed here; removed by the audit retention window.",
        "Container logs and any OpenTelemetry collector you configured.",
        "Webhook, Slack and email receivers that were sent notifications.",
        "Backups of /data, until they expire under your retention plan."
    ];

    private const string CaEvidence = "Issued-certificate record: the CA keeps it as evidence behind its CRL and OCSP answers.";
    private const string IssuedCertificate = "Part of the certificate as requested or issued; it cannot change. Revoke the certificate if it should not stay valid.";
    private const string History = "Certificate history kept for accountability.";
    private const string ApprovalRecord = "Approval record kept for accountability until Approvals:RetentionDays.";
    private const string BulkRecord = "Bulk operation record kept for accountability until BulkOperations:RetentionDays.";
    private const string AuditCopy = "Copy of the hash-chained audit log; removed with the audit retention window.";
    private const string EstCredential = "EST enrollment credential; remove it on the EST settings page if it is no longer needed.";
    private const string PendingDelivery = "Notification not sent yet; erase again after it is delivered or fails.";

    /// <summary>The report for <paramref name="query"/>.</summary>
    public async Task<DataSubjectReport> ExportAsync(DataSubjectQuery query, CancellationToken ct = default)
    {
        var records = await FindAsync(Normalized.From(query), ct);
        return new DataSubjectReport(clock.GetUtcNow().UtcDateTime, [.. records.Take(DataSubjectReport.MaxRecords)],
            records.Count > DataSubjectReport.MaxRecords, NotCovered);
    }

    /// <summary>
    /// Removes or clears every erasable value for <paramref name="query"/> in one transaction; returns the rows
    /// changed per store (every store in <see cref="ErasableStores"/> is present).
    /// </summary>
    /// <param name="query">Who.</param>
    /// <param name="ct">Cancellation.</param>
    /// <param name="claim">
    /// Runs first inside the transaction; when it returns false nothing is changed and the result is null (an
    /// erasure that another caller executed first).
    /// </param>
    public async Task<IReadOnlyDictionary<string, int>?> EraseAsync(DataSubjectQuery query, CancellationToken ct = default,
        Func<CancellationToken, Task<bool>>? claim = null)
    {
        var q = Normalized.From(query);
        var counts = ErasableStores.ToDictionary(s => s, _ => 0, StringComparer.Ordinal);
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        if (claim is not null && !await claim(ct))
            return null;

        if (q.Email is { } email)
        {
            foreach (var request in await db.CertificateRequests
                         .Where(r => r.Metadata.ContactEmail != null && r.Metadata.ContactEmail.ToLower() == email)
                         .ToListAsync(ct))
            {
                request.Metadata = request.Metadata with { ContactEmail = null };
                counts["CertificateRequests"]++;
            }

            foreach (var target in (await db.NotificationTargets.OfType<EmailTarget>().ToListAsync(ct))
                     .Where(t => t.Recipients.Any(r => Same(r, email))))
            {
                var left = target.Recipients.Where(r => !Same(r, email)).ToList();
                if (left.Count == 0) db.NotificationTargets.Remove(target);
                else target.Recipients = left;
                counts["NotificationTargets"]++;
            }

            var deliveries = await Deliveries(email).Where(d => d.Status != "Pending").ToListAsync(ct);
            db.NotificationDeliveries.RemoveRange(deliveries);
            counts["NotificationDeliveries"] = deliveries.Count;

            foreach (var account in await db.AcmeAccounts.Where(a => a.ContactsJson != null).ToListAsync(ct))
            {
                var contacts = AcmeContacts(account.ContactsJson);
                var left = contacts.Where(c => !Same(MailtoAddress(c), email)).ToList();
                if (left.Count == contacts.Count) continue;
                account.ContactsJson = left.Count == 0 ? null : JsonSerializer.Serialize(left, DataSubjectJson.Default.ListString);
                counts["AcmeAccounts"]++;
            }
        }

        if (q.Address is { } address)
        {
            counts["DeploymentObservations"] = await db.DeploymentObservations.Where(o => o.Address == address).ExecuteDeleteAsync(ct);
            counts["DeploymentReports"] = await db.DeploymentReports.Where(r => r.Address == address).ExecuteDeleteAsync(ct);
            var targets = await db.ProbeTargets.Where(t => t.Address == address).Select(t => t.Id).ToListAsync(ct);
            await db.ProbeStateChanges.Where(c => targets.Contains(c.ProbeTargetId)).ExecuteDeleteAsync(ct);
            counts["ProbeTargets"] = await db.ProbeTargets.Where(t => targets.Contains(t.Id)).ExecuteDeleteAsync(ct);
            counts["AcmeChallenges"] = await db.AcmeChallenges.Where(c => c.ValidatedAddress == address)
                .ExecuteUpdateAsync(set => set.SetProperty(c => c.ValidatedAddress, (string?)null), ct);
        }

        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return counts;
    }

    private async Task<List<DataSubjectRecord>> FindAsync(Normalized q, CancellationToken ct)
    {
        var found = new List<DataSubjectRecord>();
        void Add(string store, object id, string field, string? value, string? context, DateTime? at, string? keptReason) =>
            found.Add(new DataSubjectRecord(store, Convert.ToString(id, System.Globalization.CultureInfo.InvariantCulture)!,
                field, value, context, at, keptReason is null, keptReason));

        if (q.Name is { } name)
        {
            foreach (var r in await db.CertificateRequests.AsNoTracking()
                         .Where(r => r.RequestedBy.ToLower() == name || (r.RenewedBy != null && r.RenewedBy.ToLower() == name))
                         .Select(r => new { r.Id, r.CommonName, r.RequestedBy, r.RenewedBy, r.CreatedAtUtc }).ToListAsync(ct))
            {
                if (Same(r.RequestedBy, name)) Add("CertificateRequests", r.Id, "RequestedBy", r.RequestedBy, r.CommonName, r.CreatedAtUtc, CaEvidence);
                if (Same(r.RenewedBy, name)) Add("CertificateRequests", r.Id, "RenewedBy", r.RenewedBy, r.CommonName, r.CreatedAtUtc, CaEvidence);
            }
            foreach (var n in await db.CertificateNotes.AsNoTracking().Where(n => n.AuthorName.ToLower() == name).ToListAsync(ct))
                Add("CertificateNotes", n.Id, "AuthorName", n.AuthorName, n.RequestId.ToString(), n.CreatedAtUtc, History);
            foreach (var a in await db.ApprovalRequests.AsNoTracking()
                         .Where(a => a.RequestedByName.ToLower() == name || (a.DecidedByName != null && a.DecidedByName.ToLower() == name)).ToListAsync(ct))
            {
                if (Same(a.RequestedByName, name)) Add("ApprovalRequests", a.Id, "RequestedByName", a.RequestedByName, a.Operation, a.RequestedAtUtc, ApprovalRecord);
                if (Same(a.DecidedByName, name)) Add("ApprovalRequests", a.Id, "DecidedByName", a.DecidedByName, a.Operation, a.DecidedAtUtc, ApprovalRecord);
            }
            foreach (var b in await db.BulkOperations.AsNoTracking()
                         .Where(b => b.CreatedBy.ToLower() == name || (b.ExecutedBy != null && b.ExecutedBy.ToLower() == name)).ToListAsync(ct))
            {
                if (Same(b.CreatedBy, name)) Add("BulkOperations", b.Id, "CreatedBy", b.CreatedBy, b.Kind.ToString(), b.CreatedAtUtc, BulkRecord);
                if (Same(b.ExecutedBy, name)) Add("BulkOperations", b.Id, "ExecutedBy", b.ExecutedBy, b.Kind.ToString(), b.ExecutedAtUtc, BulkRecord);
            }
            foreach (var e in await db.LifecycleEvents.AsNoTracking().Where(e => e.PerformedBy.ToLower() == name)
                         .OrderByDescending(e => e.OccurredAtUtc).Take(DataSubjectReport.MaxRecords + 1).ToListAsync(ct))
                Add("LifecycleEvents", e.Id, "PerformedBy", e.PerformedBy, e.Action, e.OccurredAtUtc, AuditCopy);
            foreach (var c in await db.EstEnrollmentCredentials.AsNoTracking().Where(c => c.Username.ToLower() == name).ToListAsync(ct))
                Add("EstEnrollmentCredentials", c.Id, "Username", c.Username, c.Description, c.CreatedAtUtc, EstCredential);
        }

        if (q.Subject is { } subject)
        {
            foreach (var r in await db.CertificateRequests.AsNoTracking()
                         .Where(r => r.RequestedBySubject == subject || r.RenewedBySubject == subject)
                         .Select(r => new { r.Id, r.CommonName, r.RequestedBySubject, r.RenewedBySubject, r.CreatedAtUtc }).ToListAsync(ct))
            {
                if (r.RequestedBySubject == subject) Add("CertificateRequests", r.Id, "RequestedBySubject", subject, r.CommonName, r.CreatedAtUtc, CaEvidence);
                if (r.RenewedBySubject == subject) Add("CertificateRequests", r.Id, "RenewedBySubject", subject, r.CommonName, r.CreatedAtUtc, CaEvidence);
            }
            foreach (var n in await db.CertificateNotes.AsNoTracking().Where(n => n.AuthorSubject == subject).ToListAsync(ct))
                Add("CertificateNotes", n.Id, "AuthorSubject", subject, n.RequestId.ToString(), n.CreatedAtUtc, History);
            foreach (var a in await db.ApprovalRequests.AsNoTracking()
                         .Where(a => a.RequestedBySubject == subject || a.DecidedBySubject == subject).ToListAsync(ct))
            {
                if (a.RequestedBySubject == subject) Add("ApprovalRequests", a.Id, "RequestedBySubject", subject, a.Operation, a.RequestedAtUtc, ApprovalRecord);
                if (a.DecidedBySubject == subject) Add("ApprovalRequests", a.Id, "DecidedBySubject", subject, a.Operation, a.DecidedAtUtc, ApprovalRecord);
            }
            foreach (var b in await db.BulkOperations.AsNoTracking().Where(b => b.CreatedBySubject == subject).ToListAsync(ct))
                Add("BulkOperations", b.Id, "CreatedBySubject", subject, b.Kind.ToString(), b.CreatedAtUtc, BulkRecord);
        }

        if (q.Email is { } email)
        {
            foreach (var r in await db.CertificateRequests.AsNoTracking()
                         .Where(r => (r.Metadata.ContactEmail != null && r.Metadata.ContactEmail.ToLower() == email)
                                     || r.CommonName.ToLower() == email
                                     || (r.PropertiesJson != null && r.PropertiesJson.ToLower().Contains(email)))
                         .Select(r => new { r.Id, r.CommonName, r.Metadata.ContactEmail, r.PropertiesJson, r.CreatedAtUtc }).ToListAsync(ct))
            {
                if (Same(r.ContactEmail, email)) Add("CertificateRequests", r.Id, "Metadata.ContactEmail", r.ContactEmail, r.CommonName, r.CreatedAtUtc, null);
                if (Same(r.CommonName, email)) Add("CertificateRequests", r.Id, "CommonName", r.CommonName, r.CommonName, r.CreatedAtUtc, IssuedCertificate);
                if (r.PropertiesJson?.Contains(email, StringComparison.OrdinalIgnoreCase) == true)
                    Add("CertificateRequests", r.Id, "PropertiesJson", email, r.CommonName, r.CreatedAtUtc, IssuedCertificate);
            }

            var subscriptions = await db.NotificationSubscriptions.AsNoTracking().ToDictionaryAsync(s => s.Id, s => s.Name, ct);
            foreach (var t in (await db.NotificationTargets.AsNoTracking().OfType<EmailTarget>().ToListAsync(ct))
                     .Where(t => t.Recipients.Any(r => Same(r, email))))
                Add("NotificationTargets", t.Id, "Recipients", t.Recipients.First(r => Same(r, email)),
                    subscriptions.GetValueOrDefault(t.SubscriptionId), t.CreatedAtUtc, null);

            foreach (var d in await Deliveries(email).AsNoTracking().OrderByDescending(d => d.CreatedAtUtc)
                         .Take(DataSubjectReport.MaxRecords + 1).ToListAsync(ct))
                Add("NotificationDeliveries", d.Id, d.ResolvedRecipients?.Any(r => Same(r, email)) == true ? "ResolvedRecipients" : "Payload",
                    email, d.EventType, d.CreatedAtUtc, d.Status == "Pending" ? PendingDelivery : null);

            foreach (var a in await db.AcmeAccounts.AsNoTracking().Where(a => a.ContactsJson != null && a.ContactsJson.ToLower().Contains(email)).ToListAsync(ct))
                if (AcmeContacts(a.ContactsJson).Any(c => Same(MailtoAddress(c), email)))
                    Add("AcmeAccounts", a.Id, "ContactsJson", "mailto:" + email, null, a.CreatedAtUtc, null);

            foreach (var e in await db.LifecycleEvents.AsNoTracking().Where(e => e.Detail != null && e.Detail.ToLower().Contains(email))
                         .OrderByDescending(e => e.OccurredAtUtc).Take(DataSubjectReport.MaxRecords + 1).ToListAsync(ct))
                Add("LifecycleEvents", e.Id, "Detail", email, e.Action, e.OccurredAtUtc, AuditCopy);
        }

        if (q.Address is { } address)
        {
            foreach (var o in await db.DeploymentObservations.AsNoTracking().Where(o => o.Address == address).ToListAsync(ct))
                Add("DeploymentObservations", o.Id, "Address", address, o.Source.ToString(), o.LastSeenUtc, null);
            foreach (var r in await db.DeploymentReports.AsNoTracking().Where(r => r.Address == address).ToListAsync(ct))
                Add("DeploymentReports", r.Id, "Address", address, r.Name, r.LastSeenUtc, null);
            foreach (var t in await db.ProbeTargets.AsNoTracking().Where(t => t.Address == address).ToListAsync(ct))
                Add("ProbeTargets", t.Id, "Address", address, t.Name, t.LastCheckedUtc, null);
            foreach (var c in await db.AcmeChallenges.AsNoTracking().Where(c => c.ValidatedAddress == address)
                         .Select(c => new { c.Id, c.Type, c.ValidatedAtUtc }).ToListAsync(ct))
                Add("AcmeChallenges", c.Id, "ValidatedAddress", address, c.Type, c.ValidatedAtUtc, null);
        }

        return found;
    }

    private IQueryable<NotificationDelivery> Deliveries(string email) =>
        db.NotificationDeliveries.Where(d => (d.ResolvedRecipients != null && d.ResolvedRecipients.Any(r => r.ToLower() == email))
                                             || d.Payload.ToLower().Contains(email));

    private static bool Same(string? stored, string wanted) =>
        stored is not null && string.Equals(stored.Trim(), wanted, StringComparison.OrdinalIgnoreCase);

    private static List<string> AcmeContacts(string? json)
    {
        if (string.IsNullOrEmpty(json)) return [];
        try { return JsonSerializer.Deserialize(json, DataSubjectJson.Default.ListString) ?? []; }
        catch (JsonException) { return []; }
    }

    private static string? MailtoAddress(string contact) =>
        contact.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) ? contact["mailto:".Length..] : null;

    /// <summary>The query with each field trimmed, name and email lower-cased, the address normalized.</summary>
    private sealed record Normalized(string? Name, string? Subject, string? Email, string? Address)
    {
        public static Normalized From(DataSubjectQuery query) => new(
            Lower(query.Name), Blank(query.Subject), Lower(query.Email),
            Blank(query.Address) is { } text && IPAddress.TryParse(text, out var ip) ? Deployment.DeploymentObservationRecorder.Normalize(ip) : null);

        private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
        private static string? Lower(string? value) => Blank(value)?.ToLowerInvariant();
    }
}

/// <summary>Source-generated JSON for the ACME contact list, the stored query and the erasure counts.</summary>
[System.Text.Json.Serialization.JsonSerializable(typeof(List<string>))]
[System.Text.Json.Serialization.JsonSerializable(typeof(DataSubjectQuery))]
[System.Text.Json.Serialization.JsonSerializable(typeof(Dictionary<string, int>))]
internal sealed partial class DataSubjectJson : System.Text.Json.Serialization.JsonSerializerContext;
