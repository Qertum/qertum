using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Qertum.QueueConsumer;
using Qertum.Services;
using Qertum.Services.BackgroundJobs;
using Qertum.Services.Deployment.Probe;
using Qertum.Services.Notices;

namespace Qertum.Tests.Deployment;

/// <summary>A revoked or expired certificate is still looked for, at names already probed, and raises a notice while it is served.</summary>
public sealed class EndedCertificateTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Name = "www.probe.local";

    private static ProbeFixture Fixture() => new(new() { [Name] = [IPAddress.Loopback] });

    private static DateTime Now(ProbeFixture f) => f.Host.Clock.GetUtcNow().UtcDateTime;

    private static async Task ChangeAsync(ProbeFixture f, CertificateRequestId id, Action<Qertum.Services.CertificateRequest> change)
    {
        await using var db = f.Db();
        change(await db.CertificateRequests.SingleAsync(r => r.Id == id, Ct));
        await db.SaveChangesAsync(Ct);
    }

    private static Task RevokeAsync(ProbeFixture f, CertificateRequestId id) => ChangeAsync(f, id, r =>
    {
        r.Status = CertificateRequestStatus.Revoked;
        r.RevokedAtUtc = Now(f);
    });

    private static async Task<List<string?>> ScheduledAsync(ProbeFixture f)
    {
        await using var scope = f.Host.Services.CreateAsyncScope();
        await new EndpointProbeScheduleJobHandler(scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>(),
                scope.ServiceProvider.GetRequiredService<IBackgroundJobQueue>(), Options.Create(f.Options), f.Host.Clock)
            .HandleAsync(new BackgroundJob { JobType = WellKnownJobTypes.EndpointProbeSchedule }, Ct);
        await using var db = f.Db();
        return await db.BackgroundJobs.Where(j => j.JobType == WellKnownJobTypes.EndpointProbe).Select(j => j.ConcurrencyKey).ToListAsync(Ct);
    }

    private static async Task<(List<Notice> Notices, List<WebhookEvent> Events)> SweepAsync(ProbeFixture f)
    {
        await using var db = f.Db();
        var webhooks = new NoticeTestHost.RecordingWebhooks();
        await new NoticeSweeper(db, f.Audit, webhooks, Options.Create(new NoticesOptions()), f.Host.Clock).RunAsync(Ct);
        return (await db.Notices.AsNoTracking().Where(n => n.Kind == NoticeKind.InvalidStillServed).OrderBy(n => n.Step).ToListAsync(Ct),
            webhooks.Events);
    }

    private static async Task<(ProbeFixture F, CertificateRequestId Id)> TargetAsync(ProbeState state, string address = "10.0.0.5")
    {
        var f = Fixture();
        await f.SettingsAsync();
        var (_, _, leaf) = TestTlsEndpoint.Chain(Name);
        var id = await f.IssuedAsync(leaf);
        await ChangeAsync(f, id, r => r.ValidTo = Now(f).AddDays(20));
        await using var db = f.Db();
        db.ProbeTargets.Add(new ProbeTarget
        {
            CertificateRequestId = id, Name = Name, Address = address, Port = 443, State = state,
            StateSinceUtc = Now(f), LastCheckedUtc = Now(f)
        });
        await db.SaveChangesAsync(Ct);
        return (f, id);
    }

    private static async Task ProbedAsync(ProbeFixture f, CertificateRequestId id, ProbeState state)
    {
        await using var db = f.Db();
        var target = await db.ProbeTargets.SingleAsync(t => t.CertificateRequestId == id, Ct);
        target.State = state;
        target.LastCheckedUtc = Now(f);
        await db.SaveChangesAsync(Ct);
    }

    [Fact]
    public async Task ARevokedCertificateServed_RaisesTheNotice_TheRenewalServed_ResolvesIt()
    {
        await using var f = Fixture();
        var (_, oldIntermediate, oldLeaf) = TestTlsEndpoint.Chain(Name);
        var (_, newIntermediate, newLeaf) = TestTlsEndpoint.Chain(Name);
        var old = await f.IssuedAsync(oldLeaf);

        await using (var endpoint = TestTlsEndpoint.Serving(oldLeaf, [oldIntermediate]))
        {
            await f.SettingsAsync(port: endpoint.Port);
            await f.RunAsync(old);
            Assert.Empty((await SweepAsync(f)).Notices);   // served, and good

            f.Host.Clock.Advance(TimeSpan.FromHours(1));
            await RevokeAsync(f, old);
            Assert.Empty((await SweepAsync(f)).Notices);   // not looked at since the revocation

            f.Host.Clock.Advance(TimeSpan.FromHours(1));
            Assert.False((await f.RunAsync(old)).Skipped);
            var (notices, events) = await SweepAsync(f);
            var notice = Assert.Single(notices);
            Assert.Equal((old, NoticeStatus.Open, 1, (CertificateRequestId?)null), (notice.RequestId, notice.Status, notice.Step, notice.SourceRequestId));
            var sent = Assert.Single(events);
            Assert.Equal(WellKnownWebhookEvents.InvalidCertificateServed, sent.EventType);
        }

        await f.IssuedAsync(newLeaf, renewedFrom: old);
        await using (var endpoint = TestTlsEndpoint.Serving(newLeaf, [newIntermediate]))
        {
            await f.SettingsAsync(port: endpoint.Port);
            f.Host.Clock.Advance(TimeSpan.FromHours(1));
            await f.RunAsync(old);
        }
        Assert.Equal(NoticeStatus.Resolved, Assert.Single((await SweepAsync(f)).Notices).Status);
    }

    [Fact]
    public async Task AnExpiredCertificateServed_RaisesOnce_AndAgainAfterItCameBack()
    {
        var (f, id) = await TargetAsync(ProbeState.Current);
        await using var _ = f;
        f.Host.Clock.Advance(TimeSpan.FromDays(21));
        await ProbedAsync(f, id, ProbeState.Current);
        await SweepAsync(f);
        Assert.Single((await SweepAsync(f)).Notices);

        f.Host.Clock.Advance(TimeSpan.FromDays(1));
        await ProbedAsync(f, id, ProbeState.Other);
        Assert.Equal(NoticeStatus.Resolved, Assert.Single((await SweepAsync(f)).Notices).Status);

        f.Host.Clock.Advance(TimeSpan.FromDays(1));
        await ProbedAsync(f, id, ProbeState.Current);
        Assert.Equal([(1, NoticeStatus.Resolved), (2, NoticeStatus.Open)], (await SweepAsync(f)).Notices.Select(n => (n.Step, n.Status)));
    }

    [Fact]
    public async Task ProbingSwitchedOff_NeverProbe_OrTheFollowUpOver_ResolvesIt()
    {
        foreach (var end in new Func<ProbeFixture, CertificateRequestId, Task>[]
                 {
                     (f, _) => f.SettingsAsync(enabled: false),
                     (f, id) => ChangeAsync(f, id, r => r.ProbeExcluded = true),
                     (f, _) => { f.Host.Clock.Advance(TimeSpan.FromDays(EndedCertificates.FollowUpDays)); return Task.CompletedTask; }
                 })
        {
            var (f, id) = await TargetAsync(ProbeState.Current);
            await using var _ = f;
            await RevokeAsync(f, id);
            await ProbedAsync(f, id, ProbeState.Current);
            Assert.Equal(NoticeStatus.Open, Assert.Single((await SweepAsync(f)).Notices).Status);

            await end(f, id);
            Assert.Equal(NoticeStatus.Resolved, Assert.Single((await SweepAsync(f)).Notices).Status);
        }
    }

    [Fact]
    public async Task ARevokedCertificate_IsProbedOnlyAtNamesAlreadyProbed()
    {
        await using var f = Fixture();
        await f.SettingsAsync();
        var (_, _, leaf) = TestTlsEndpoint.Chain(Name);
        var id = await f.IssuedAsync(leaf);
        await RevokeAsync(f, id);

        var summary = await f.RunAsync(id);

        Assert.True(summary.Skipped);
        Assert.Equal(0, f.Resolver.Calls);
        Assert.Empty(await ScheduledAsync(f));
    }

    [Fact]
    public async Task TheScheduler_FollowsUp_ForABoundedTime()
    {
        var (f, id) = await TargetAsync(ProbeState.Current);
        await using var _ = f;
        await RevokeAsync(f, id);
        Assert.Empty(await ScheduledAsync(f));   // probed within the interval

        f.Host.Clock.Advance(TimeSpan.FromHours(25));
        Assert.Equal([$"endpoint-probe:{id.Value}"], await ScheduledAsync(f));
    }

    [Fact]
    public async Task TheScheduler_StopsAfterTheFollowUp()
    {
        var (f, id) = await TargetAsync(ProbeState.Current);
        await using var _ = f;
        await RevokeAsync(f, id);
        f.Host.Clock.Advance(TimeSpan.FromDays(EndedCertificates.FollowUpDays));
        Assert.Empty(await ScheduledAsync(f));
    }

    [Theory]
    [InlineData(ProbeState.Current, true)]
    [InlineData(ProbeState.Other, false)]
    public async Task ARenewedOne_IsFollowedUp_UntilItIsSeenGone(ProbeState afterRevocation, bool queued)
    {
        var (f, id) = await TargetAsync(ProbeState.Current);
        await using var _ = f;
        var (_, _, leaf) = TestTlsEndpoint.Chain(Name);
        var renewal = await f.IssuedAsync(leaf, renewedFrom: id);
        await ChangeAsync(f, renewal, r => r.ProbeExcluded = true);   // only the old one can be queued
        await RevokeAsync(f, id);
        await ProbedAsync(f, id, afterRevocation);

        f.Host.Clock.Advance(TimeSpan.FromHours(25));
        Assert.Equal(queued ? [$"endpoint-probe:{id.Value}"] : [], await ScheduledAsync(f));
    }
}
