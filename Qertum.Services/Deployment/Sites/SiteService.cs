using System.Net;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Qertum.Services.Deployment.Sites;

/// <summary>Outcome of a site write.</summary>
public enum SiteOutcome
{
    /// <summary>Written (or, for an update, unchanged).</summary>
    Done,

    /// <summary>No such site.</summary>
    NotFound,

    /// <summary>Another site has the name, ignoring case.</summary>
    NameTaken,

    /// <summary>Another site holds one of the ranges.</summary>
    RangeTaken
}

/// <summary>Result of a site write: the outcome, the site when done, and a conflict detail.</summary>
public sealed record SiteResult(SiteOutcome Outcome, SiteInfo? Site = null, string? Detail = null);

/// <summary>Site administration and the matcher that places addresses at sites.</summary>
public sealed class SiteService(CertificateRequestDbContext db, IAuditLogService auditLog, TimeProvider? timeProvider = null)
{
    private const int SqliteConstraint = 19;
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

    /// <summary>Every site, by name.</summary>
    public async Task<IReadOnlyList<SiteInfo>> ListAsync(CancellationToken ct = default)
    {
        var sites = await db.Sites.AsNoTracking().ToListAsync(ct);
        var ranges = await db.SiteRanges.AsNoTracking().ToListAsync(ct);
        var bySite = ranges.ToLookup(r => r.SiteId, r => r.Network);
        return [.. sites.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).Select(s => Info(s, bySite[s.Id]))];
    }

    /// <summary>One site, or null.</summary>
    public async Task<SiteInfo?> GetAsync(SiteId id, CancellationToken ct = default)
    {
        var site = await db.Sites.AsNoTracking().SingleOrDefaultAsync(s => s.Id == id, ct);
        if (site is null) return null;
        return Info(site, await db.SiteRanges.AsNoTracking().Where(r => r.SiteId == id).Select(r => r.Network).ToListAsync(ct));
    }

    /// <summary>A matcher over every site's ranges, for placing observed addresses.</summary>
    public Task<SiteMatcher> LoadMatcherAsync(CancellationToken ct = default) => LoadMatcherAsync(db, ct);

    /// <summary>A matcher over every site's ranges read through <paramref name="db"/>.</summary>
    public static async Task<SiteMatcher> LoadMatcherAsync(CertificateRequestDbContext db, CancellationToken ct = default)
    {
        var rows = await (from r in db.SiteRanges.AsNoTracking()
                          join s in db.Sites.AsNoTracking() on r.SiteId equals s.Id
                          select new { s.Id, s.Name, s.Latitude, s.Longitude, r.Network }).ToListAsync(ct);
        return SiteMatcher.Create(rows.Select(r => (new SitePlace(new SiteRef(r.Id, r.Name), r.Latitude, r.Longitude), IPNetwork.Parse(r.Network))));
    }

    /// <summary>Creates a site from a validated body; audited <c>SiteCreated</c>.</summary>
    public async Task<SiteResult> CreateAsync(SaveSiteRequest body, string performedBy, CancellationToken ct = default)
    {
        var (name, ranges) = (body.Name!.Trim(), SaveSiteRequestValidator.CanonicalRanges(body.Ranges!));
        if (await ConflictAsync(null, name, ranges, ct) is { } conflict) return conflict;

        var now = clock.GetUtcNow().UtcDateTime;
        var site = new Site { Name = name, Latitude = body.Latitude!.Value, Longitude = body.Longitude!.Value, CreatedAtUtc = now, UpdatedAtUtc = now };
        db.Sites.Add(site);
        db.SiteRanges.AddRange(ranges.Select(r => new SiteRange { SiteId = site.Id, Network = r }));
        if (await SaveAsync(ct) is { } raced) return raced;

        // No resource id: a site has no lifecycle timeline, so the id travels in the detail.
        await auditLog.LogAsync("SiteCreated", performedBy, null, site.Name,
            detail: $"site {site.Id} at {site.Latitude}, {site.Longitude}; ranges: {string.Join(", ", ranges)}", cancellationToken: ct);
        return new SiteResult(SiteOutcome.Done, Info(site, ranges));
    }

    /// <summary>Replaces a site with a validated body; audited <c>SiteUpdated</c> when anything changed.</summary>
    public async Task<SiteResult> UpdateAsync(SiteId id, SaveSiteRequest body, string performedBy, CancellationToken ct = default)
    {
        var site = await db.Sites.SingleOrDefaultAsync(s => s.Id == id, ct);
        if (site is null) return new SiteResult(SiteOutcome.NotFound);
        var (name, ranges) = (body.Name!.Trim(), SaveSiteRequestValidator.CanonicalRanges(body.Ranges!));
        if (await ConflictAsync(id, name, ranges, ct) is { } conflict) return conflict;

        var existing = await db.SiteRanges.Where(r => r.SiteId == id).ToListAsync(ct);
        var oldRanges = existing.Select(r => r.Network).Order(StringComparer.Ordinal).ToList();
        var changes = new List<string>();
        if (!string.Equals(site.Name, name, StringComparison.Ordinal)) changes.Add($"name: {site.Name} -> {name}");
        if (site.Latitude != body.Latitude || site.Longitude != body.Longitude)
            changes.Add($"location: {site.Latitude}, {site.Longitude} -> {body.Latitude}, {body.Longitude}");
        if (!oldRanges.SequenceEqual(ranges)) changes.Add($"ranges: {string.Join(", ", oldRanges)} -> {string.Join(", ", ranges)}");
        if (changes.Count == 0) return new SiteResult(SiteOutcome.Done, Info(site, oldRanges));

        site.Name = name;
        site.Latitude = body.Latitude!.Value;
        site.Longitude = body.Longitude!.Value;
        site.UpdatedAtUtc = clock.GetUtcNow().UtcDateTime;
        // Removed and added in one save; a kept network is left in place so the unique index never sees it twice.
        db.SiteRanges.RemoveRange(existing.Where(r => !ranges.Contains(r.Network)));
        db.SiteRanges.AddRange(ranges.Except(oldRanges).Select(r => new SiteRange { SiteId = id, Network = r }));
        if (await SaveAsync(ct) is { } raced) return raced;

        await auditLog.LogAsync("SiteUpdated", performedBy, null, site.Name, detail: $"site {id}: {string.Join("; ", changes)}", cancellationToken: ct);
        return new SiteResult(SiteOutcome.Done, Info(site, ranges));
    }

    /// <summary>Deletes a site and its ranges; audited <c>SiteDeleted</c>.</summary>
    public async Task<SiteOutcome> DeleteAsync(SiteId id, string performedBy, CancellationToken ct = default)
    {
        var site = await db.Sites.AsNoTracking().SingleOrDefaultAsync(s => s.Id == id, ct);
        if (site is null) return SiteOutcome.NotFound;
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var ranges = await db.SiteRanges.Where(r => r.SiteId == id).Select(r => r.Network).ToListAsync(ct);
        await db.SiteRanges.Where(r => r.SiteId == id).ExecuteDeleteAsync(ct);
        if (await db.Sites.Where(s => s.Id == id).ExecuteDeleteAsync(ct) == 0) return SiteOutcome.NotFound;
        await transaction.CommitAsync(ct);
        await auditLog.LogAsync("SiteDeleted", performedBy, null, site.Name,
            detail: $"site {id}; ranges: {string.Join(", ", ranges.Order(StringComparer.Ordinal))}", cancellationToken: ct);
        return SiteOutcome.Done;
    }

    private async Task<SiteResult?> ConflictAsync(SiteId? self, string name, IReadOnlyList<string> ranges, CancellationToken ct)
    {
        // The column is NOCASE, so = ignores case.
        if (await db.Sites.AnyAsync(s => s.Name == name && (self == null || s.Id != self), ct))
            return new SiteResult(SiteOutcome.NameTaken, Detail: $"A site named '{name}' already exists.");
        var taken = await (from r in db.SiteRanges
                           join s in db.Sites on r.SiteId equals s.Id
                           where ranges.Contains(r.Network) && (self == null || r.SiteId != self)
                           select new { r.Network, s.Name }).FirstOrDefaultAsync(ct);
        return taken is null ? null
            : new SiteResult(SiteOutcome.RangeTaken, Detail: $"{taken.Network} already belongs to site '{taken.Name}'.");
    }

    private async Task<SiteResult?> SaveAsync(CancellationToken ct)
    {
        try
        {
            await db.SaveChangesAsync(ct);
            return null;
        }
        catch (DbUpdateException ex) when (ex.InnerException is SqliteException { SqliteErrorCode: SqliteConstraint })
        {
            // Another writer took the name or a range between the check and the save.
            db.ChangeTracker.Clear();
            return new SiteResult(SiteOutcome.RangeTaken, Detail: "Another site took the name or a range at the same time; reload and retry.");
        }
    }

    private static SiteInfo Info(Site site, IEnumerable<string> ranges) =>
        new(site.Id, site.Name, site.Latitude, site.Longitude, [.. ranges.Order(StringComparer.Ordinal)], site.CreatedAtUtc, site.UpdatedAtUtc);
}
