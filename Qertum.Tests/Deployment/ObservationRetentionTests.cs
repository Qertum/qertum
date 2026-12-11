using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Qertum.QueueConsumer;
using Qertum.Services;
using Qertum.Services.Lifecycle;

namespace Qertum.Tests.Deployment;

public sealed class ObservationRetentionTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task TheSweep_DeletesRowsLastSeenBeforeTheCutoff_AndKeepsTheRest()
    {
        var ct = TestContext.Current.CancellationToken;
        var database = SharedInMemoryDatabase.Create(createSchema: true);
        var cutoff = Now.UtcDateTime.AddDays(-400);
        await using (var db = database.CreateContext())
        {
            var request = new CertificateRequest { CommonName = "old.contoso.local", RequestedBy = "seed", Type = "WebServer" };
            db.CertificateRequests.Add(request);
            db.DeploymentObservations.AddRange(
                Row(request.Id, "198.51.100.1", cutoff.AddSeconds(-1)),
                Row(request.Id, "198.51.100.2", cutoff),
                Row(request.Id, "198.51.100.3", Now.UtcDateTime.AddDays(-1)));
            await db.SaveChangesAsync(ct);
        }

        await using var context = database.CreateContext();
        var handler = new LifecycleEventRetentionJobHandler(
            context,
            Options.Create(new LifecycleEventsOptions()),
            Options.Create(new AuditLogOptions()),
            Options.Create(new DeploymentTrackingOptions { ObservationRetentionDays = 400 }),
            new FakeTimeProvider(Now),
            NullLogger<LifecycleEventRetentionJobHandler>.Instance);

        var (_, _, observations, _) = await handler.SweepAsync(ct);
        var result = await handler.HandleAsync(new BackgroundJob(), ct);

        Assert.Equal(1, observations);
        Assert.Equal("diagnostic=0, audit=0, observations=0, probes=0", result);
        await using var check = database.CreateContext();
        Assert.Equal(["198.51.100.2", "198.51.100.3"], (await check.DeploymentObservations.Select(o => o.Address!).ToListAsync(ct)).Order());
    }

    [Fact]
    public async Task Sweep_DeletesOldProbeHistoryAndStaleTargets()
    {
        var ct = TestContext.Current.CancellationToken;
        var database = SharedInMemoryDatabase.Create(createSchema: true);
        var cutoff = Now.UtcDateTime.AddDays(-400);
        Guid staleTargetId, liveTargetId;
        await using (var db = database.CreateContext())
        {
            var request = new CertificateRequest { CommonName = "probed.contoso.local", RequestedBy = "seed", Type = "WebServer" };
            db.CertificateRequests.Add(request);
            var stale = new ProbeTarget { CertificateRequestId = request.Id, Name = "old.contoso.local", Port = 443, LastCheckedUtc = cutoff.AddSeconds(-1) };
            var live = new ProbeTarget { CertificateRequestId = request.Id, Name = "www.contoso.local", Port = 443, LastCheckedUtc = Now.UtcDateTime.AddDays(-1) };
            (staleTargetId, liveTargetId) = (stale.Id, live.Id);
            db.ProbeTargets.AddRange(stale, live);
            db.ProbeStateChanges.AddRange(
                new ProbeStateChange { ProbeTargetId = stale.Id, ToState = ProbeState.Current, AtUtc = Now.UtcDateTime.AddDays(-500) },
                new ProbeStateChange { ProbeTargetId = live.Id, ToState = ProbeState.Current, AtUtc = cutoff.AddSeconds(-1) },
                new ProbeStateChange { ProbeTargetId = live.Id, FromState = ProbeState.Current, ToState = ProbeState.Stale, AtUtc = cutoff });
            await db.SaveChangesAsync(ct);
        }

        await using var context = database.CreateContext();
        var handler = new LifecycleEventRetentionJobHandler(
            context,
            Options.Create(new LifecycleEventsOptions()),
            Options.Create(new AuditLogOptions()),
            Options.Create(new DeploymentTrackingOptions { ObservationRetentionDays = 400 }),
            new FakeTimeProvider(Now),
            NullLogger<LifecycleEventRetentionJobHandler>.Instance);

        var (_, _, _, probes) = await handler.SweepAsync(ct);

        Assert.Equal(3, probes); // one stale target, its change, and one old change of the live target
        await using var check = database.CreateContext();
        Assert.Equal([liveTargetId], await check.ProbeTargets.Select(t => t.Id).ToListAsync(ct));
        var left = Assert.Single(await check.ProbeStateChanges.ToListAsync(ct));
        Assert.Equal(cutoff, left.AtUtc);
        Assert.NotEqual(staleTargetId, left.ProbeTargetId);
    }

    [Fact]
    public void TheDefault_Is400Days() => Assert.Equal(400, new DeploymentTrackingOptions().ObservationRetentionDays);

    private static DeploymentObservation Row(CertificateRequestId id, string address, DateTime lastSeen) => new()
    {
        CertificateRequestId = id, Source = DeploymentObservationSource.EstPeer, Address = address,
        FirstSeenUtc = lastSeen, LastSeenUtc = lastSeen
    };
}
