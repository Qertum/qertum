using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Time.Testing;
using Qertum.Services;
using Qertum.Services.Deployment;

namespace Qertum.Tests.Deployment;

public sealed class DeploymentObservationRecorderTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly DateTimeOffset T0 = new(2026, 12, 8, 10, 0, 0, TimeSpan.Zero);
    private readonly SharedInMemoryDatabase database = SharedInMemoryDatabase.Create(createSchema: true);
    private readonly FakeTimeProvider clock = new(T0);

    private async Task<CertificateRequestId> RequestAsync()
    {
        await using var db = database.CreateContext();
        var request = new CertificateRequest { CommonName = $"{Guid.NewGuid():N}.contoso.local", RequestedBy = "alice", Status = CertificateRequestStatus.Issued };
        db.CertificateRequests.Add(request);
        await db.SaveChangesAsync(Ct);
        return request.Id;
    }

    private async Task RecordAsync(CertificateRequestId id, DeploymentObservationSource source, string? address, string? identifier = null)
    {
        await using var db = database.CreateContext();
        await new DeploymentObservationRecorder(db, clock).RecordAsync(id, source, address is null ? null : IPAddress.Parse(address), identifier, Ct);
    }

    private async Task<List<DeploymentObservation>> RowsAsync()
    {
        await using var db = database.CreateContext();
        return await db.DeploymentObservations.AsNoTracking().ToListAsync(Ct);
    }

    [Fact]
    public async Task Record_NewAddress_InsertsFirstEqualsLast()
    {
        var id = await RequestAsync();
        await RecordAsync(id, DeploymentObservationSource.EstPeer, "10.0.0.5");

        var row = Assert.Single(await RowsAsync());
        Assert.Equal(id, row.CertificateRequestId);
        Assert.Equal("10.0.0.5", row.Address);
        Assert.Null(row.Identifier);
        Assert.Equal(T0.UtcDateTime, row.FirstSeenUtc);
        Assert.Equal(T0.UtcDateTime, row.LastSeenUtc);
    }

    [Fact]
    public async Task Record_SameAddressLater_MovesOnlyLastSeen()
    {
        var id = await RequestAsync();
        await RecordAsync(id, DeploymentObservationSource.EstPeer, "10.0.0.5");
        clock.Advance(TimeSpan.FromHours(1));
        await RecordAsync(id, DeploymentObservationSource.EstPeer, "10.0.0.5");

        var row = Assert.Single(await RowsAsync());
        Assert.Equal(T0.UtcDateTime, row.FirstSeenUtc);
        Assert.Equal(T0.UtcDateTime.AddHours(1), row.LastSeenUtc);
    }

    [Fact]
    public async Task Record_Ipv4MappedV6_StoredAsIpv4()
    {
        var id = await RequestAsync();
        await RecordAsync(id, DeploymentObservationSource.EstPeer, "::ffff:10.0.0.5");
        Assert.Equal("10.0.0.5", Assert.Single(await RowsAsync()).Address);
    }

    [Fact]
    public async Task Record_RetrievedTwice_OneRow()
    {
        var id = await RequestAsync();
        await RecordAsync(id, DeploymentObservationSource.Retrieved, null);
        clock.Advance(TimeSpan.FromMinutes(5));
        await RecordAsync(id, DeploymentObservationSource.Retrieved, null);

        var row = Assert.Single(await RowsAsync());
        Assert.Null(row.Address);
        Assert.Equal(T0.UtcDateTime.AddMinutes(5), row.LastSeenUtc);
    }

    [Fact]
    public async Task Record_RetrievedConcurrently_OneRow()
    {
        var id = await RequestAsync();
        await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(() => RecordAsync(id, DeploymentObservationSource.Retrieved, null), Ct)));
        Assert.Single(await RowsAsync());
    }

    [Fact]
    public async Task Record_LosingTheInsertRace_UpdatesInstead()
    {
        var id = await RequestAsync();
        await using var db = database.CreateContext();
        var recorder = new DeploymentObservationRecorder(db, clock)
        {
            // Another writer inserts between this recorder's lookup and its insert.
            BeforeInsert = async () =>
            {
                await using var other = database.CreateContext();
                other.DeploymentObservations.Add(new DeploymentObservation
                {
                    CertificateRequestId = id, Source = DeploymentObservationSource.Retrieved,
                    FirstSeenUtc = T0.UtcDateTime.AddMinutes(-1), LastSeenUtc = T0.UtcDateTime.AddMinutes(-1)
                });
                await other.SaveChangesAsync(Ct);
            }
        };

        await recorder.RecordAsync(id, DeploymentObservationSource.Retrieved, null, null, Ct);

        var row = Assert.Single(await RowsAsync());
        Assert.Equal(T0.UtcDateTime.AddMinutes(-1), row.FirstSeenUtc);
        Assert.Equal(T0.UtcDateTime, row.LastSeenUtc);
    }

    [Fact]
    public async Task Record_DifferentSources_SeparateRows()
    {
        var id = await RequestAsync();
        await RecordAsync(id, DeploymentObservationSource.EstPeer, "10.0.0.5");
        await RecordAsync(id, DeploymentObservationSource.AcmeValidation, "10.0.0.5", "www.contoso.local");
        await RecordAsync(id, DeploymentObservationSource.Retrieved, null);
        Assert.Equal(3, (await RowsAsync()).Count);
    }

    [Fact]
    public async Task Record_OneServerForTwoNames_TwoAcmeRows()
    {
        var id = await RequestAsync();
        await RecordAsync(id, DeploymentObservationSource.AcmeValidation, "192.0.2.10", "a.contoso.local");
        await RecordAsync(id, DeploymentObservationSource.AcmeValidation, "192.0.2.10", "b.contoso.local");
        await RecordAsync(id, DeploymentObservationSource.AcmeValidation, "192.0.2.10", "a.contoso.local");
        Assert.Equal(["a.contoso.local", "b.contoso.local"], (await RowsAsync()).Select(r => r.Identifier).Order());
    }

    [Fact]
    public async Task List_NewestFirst()
    {
        var id = await RequestAsync();
        await RecordAsync(id, DeploymentObservationSource.EstPeer, "10.0.0.5");
        clock.Advance(TimeSpan.FromHours(1));
        await RecordAsync(id, DeploymentObservationSource.EstPeer, "10.0.0.6");
        await RecordAsync(await RequestAsync(), DeploymentObservationSource.EstPeer, "10.0.0.7");

        await using var db = database.CreateContext();
        var list = await new DeploymentObservationRecorder(db, clock).ListAsync(id, Ct);
        Assert.Equal(["10.0.0.6", "10.0.0.5"], list.Select(o => o.Address));
        Assert.All(list, o => Assert.Equal(DeploymentObservationSource.EstPeer, o.Source));
    }

    [Fact]
    public void NewAcmeValidation_UsesTheValidationTime()
    {
        var id = new CertificateRequestId(Guid.NewGuid());
        var at = T0.UtcDateTime.AddMinutes(-3);
        var row = DeploymentObservationRecorder.NewAcmeValidation(id, "192.0.2.10", "www.contoso.local", at);
        Assert.Equal((id, DeploymentObservationSource.AcmeValidation, "192.0.2.10", "www.contoso.local", at, at),
            (row.CertificateRequestId, row.Source, row.Address, row.Identifier, row.FirstSeenUtc, row.LastSeenUtc));
    }

    [Fact]
    public async Task Record_ProbeAndAcmeRowsForOneAddressAndName_Coexist()
    {
        var ct = TestContext.Current.CancellationToken;
        var database = SharedInMemoryDatabase.Create(createSchema: true);
        var id = new CertificateRequestId(Guid.NewGuid());
        await using var db = database.CreateContext();
        db.DeploymentObservations.Add(DeploymentObservationRecorder.NewAcmeValidation(id, "192.0.2.10", "www.contoso.local", DateTime.UtcNow));
        await db.SaveChangesAsync(ct);
        var recorder = new DeploymentObservationRecorder(db);

        await recorder.RecordAsync(id, DeploymentObservationSource.Probe, System.Net.IPAddress.Parse("192.0.2.10"), "www.contoso.local", ct);
        await recorder.RecordAsync(id, DeploymentObservationSource.Probe, System.Net.IPAddress.Parse("192.0.2.10"), "api.contoso.local", ct);
        await recorder.RecordAsync(id, DeploymentObservationSource.Probe, System.Net.IPAddress.Parse("192.0.2.10"), "www.contoso.local", ct);

        Assert.Equal(3, await db.DeploymentObservations.CountAsync(ct));
    }

    [Fact]
    public async Task AcmeRows_SameRequestAddressAndName_AreRejectedByTheUniqueIndex()
    {
        var id = new CertificateRequestId(Guid.NewGuid());
        await using var db = database.CreateContext();
        db.DeploymentObservations.Add(DeploymentObservationRecorder.NewAcmeValidation(id, "192.0.2.10", "www.contoso.local", T0.UtcDateTime));
        db.DeploymentObservations.Add(DeploymentObservationRecorder.NewAcmeValidation(id, "192.0.2.10", "www.contoso.local", T0.UtcDateTime));

        await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync(Ct));
    }
    [Fact]
    public async Task AcknowledgementRows_SameRequestAddressAndName_UpsertToOneRow()
    {
        var id = await RequestAsync();
        await RecordAsync(id, DeploymentObservationSource.Acknowledgement, "10.0.0.5", "www.contoso.local");
        clock.Advance(TimeSpan.FromHours(1));
        await RecordAsync(id, DeploymentObservationSource.Acknowledgement, "10.0.0.5", "www.contoso.local");

        var row = Assert.Single(await RowsAsync());
        Assert.Equal(DeploymentObservationSource.Acknowledgement, row.Source);
        Assert.Equal(T0.UtcDateTime, row.FirstSeenUtc);
        Assert.Equal(T0.UtcDateTime.AddHours(1), row.LastSeenUtc);
    }

    [Fact]
    public async Task AcknowledgementRow_DoesNotCollideWithProbeRow()
    {
        var id = await RequestAsync();
        await RecordAsync(id, DeploymentObservationSource.Probe, "10.0.0.5", "www.contoso.local");
        await RecordAsync(id, DeploymentObservationSource.Acknowledgement, "10.0.0.5", "www.contoso.local");

        Assert.Equal(2, (await RowsAsync()).Count);
    }

    [Fact]
    public async Task AcknowledgementRows_SameRequestAddressAndName_AreRejectedByTheUniqueIndex()
    {
        var id = new CertificateRequestId(Guid.NewGuid());
        await using var db = database.CreateContext();
        for (var i = 0; i < 2; i++)
            db.DeploymentObservations.Add(new DeploymentObservation
            {
                CertificateRequestId = id, Source = DeploymentObservationSource.Acknowledgement, Address = "192.0.2.10",
                Identifier = "www.contoso.local", FirstSeenUtc = T0.UtcDateTime, LastSeenUtc = T0.UtcDateTime
            });

        await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync(Ct));
    }
}
