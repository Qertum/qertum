using System.Net;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Qertum.Services.Deployment;

/// <summary>Writes and reads deployment observations: one row per request, source and address.</summary>
public interface IDeploymentObservationRecorder
{
    /// <summary>
    /// Records a sighting now: inserts the row, or moves <see cref="DeploymentObservation.LastSeenUtc"/> of the existing
    /// one. <paramref name="address"/> must be null for <see cref="DeploymentObservationSource.Retrieved"/>.
    /// <paramref name="seenAtUtc"/> dates a sighting reported late (null: now); the stored time never moves back.
    /// </summary>
    Task RecordAsync(CertificateRequestId id, DeploymentObservationSource source, IPAddress? address, string? identifier,
        CancellationToken ct = default, DateTime? seenAtUtc = null);

    /// <summary>The request's observations, latest sighting first.</summary>
    Task<IReadOnlyList<DeploymentObservationInfo>> ListAsync(CertificateRequestId id, CancellationToken ct = default);
}

/// <inheritdoc />
public sealed class DeploymentObservationRecorder(CertificateRequestDbContext db, TimeProvider? timeProvider = null,
    Geolocation.IGeoLocator? geoLocator = null)
    : IDeploymentObservationRecorder
{
    private const int SqliteConstraint = 19;
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

    /// <summary>Test seam: runs between the lookup and the insert, to stage a writer that wins the race.</summary>
    internal Func<Task>? BeforeInsert { get; init; }

    /// <summary>The stored text of an address: IPv4-mapped IPv6 as IPv4.</summary>
    public static string Normalize(IPAddress address) =>
        (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();

    /// <summary>
    /// A new <see cref="DeploymentObservationSource.AcmeValidation"/> row timed at the validation, for the finalize
    /// transaction to add with the certificate request link.
    /// </summary>
    public static DeploymentObservation NewAcmeValidation(CertificateRequestId id, string address, string identifier,
        DateTime validatedAtUtc) => new()
    {
        CertificateRequestId = id, Source = DeploymentObservationSource.AcmeValidation, Address = address,
        Identifier = identifier, FirstSeenUtc = validatedAtUtc, LastSeenUtc = validatedAtUtc
    };

    /// <inheritdoc />
    public async Task RecordAsync(CertificateRequestId id, DeploymentObservationSource source, IPAddress? address,
        string? identifier, CancellationToken ct = default, DateTime? seenAtUtc = null)
    {
        if ((source == DeploymentObservationSource.Retrieved) != (address is null))
            throw new ArgumentException("A retrieval carries no address; every other source needs one.", nameof(address));

        var text = address is null ? null : Normalize(address);
        var now = seenAtUtc ?? clock.GetUtcNow().UtcDateTime;
        if (await TouchAsync(id, source, text, identifier, now, ct))
            return;

        if (BeforeInsert is not null)
            await BeforeInsert();

        var row = new DeploymentObservation
        {
            CertificateRequestId = id, Source = source, Address = text, Identifier = identifier,
            FirstSeenUtc = now, LastSeenUtc = now
        };
        db.DeploymentObservations.Add(row);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is SqliteException { SqliteErrorCode: SqliteConstraint })
        {
            // Another writer inserted the same row first: this sighting becomes an update of it.
            db.Entry(row).State = EntityState.Detached;
            await TouchAsync(id, source, text, identifier, now, ct);
        }
    }

    private async Task<bool> TouchAsync(CertificateRequestId id, DeploymentObservationSource source, string? address,
        string? identifier, DateTime now, CancellationToken ct) =>
        await db.DeploymentObservations
            .Where(o => o.CertificateRequestId == id && o.Source == source && o.Address == address && o.Identifier == identifier)
            .ExecuteUpdateAsync(set => set.SetProperty(o => o.LastSeenUtc, o => o.LastSeenUtc > now ? o.LastSeenUtc : now), ct) > 0;

    /// <inheritdoc />
    public async Task<IReadOnlyList<DeploymentObservationInfo>> ListAsync(CertificateRequestId id, CancellationToken ct = default)
    {
        var rows = await db.DeploymentObservations.AsNoTracking()
            .Where(o => o.CertificateRequestId == id)
            .OrderByDescending(o => o.LastSeenUtc)
            .ToListAsync(ct);
        var sites = await Sites.SiteService.LoadMatcherAsync(db, ct);
        return [.. rows.Select(o =>
        {
            var address = o.Address is not null && IPAddress.TryParse(o.Address, out var parsed) ? parsed : null;
            var site = address is null ? null : sites.Match(address);
            return new DeploymentObservationInfo(o.Source, o.Address, o.Identifier, o.FirstSeenUtc, o.LastSeenUtc,
                o.Source == DeploymentObservationSource.Acknowledgement, site?.Site, LocationPlacement.Place(address, site, geoLocator));
        })];
    }

}
