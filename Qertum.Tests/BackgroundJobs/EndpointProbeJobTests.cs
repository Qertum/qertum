using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Qertum.QueueConsumer;
using Qertum.Services;
using Qertum.Services.BackgroundJobs;
using Qertum.Services.Deployment.Probe;
using Qertum.Tests.Deployment;

namespace Qertum.Tests.BackgroundJobs;

public sealed class EndpointProbeJobTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static EndpointProbeScheduleJobHandler Scheduler(ProbeFixture f, IServiceProvider services) =>
        new(services.GetRequiredService<CertificateRequestDbContext>(), services.GetRequiredService<IBackgroundJobQueue>(),
            Options.Create(f.Options), f.Host.Clock);

    [Fact]
    public async Task Scheduler_QueuesNewAndDueCertificates_SkipsOlderInChainAndRecent()
    {
        await using var f = new ProbeFixture();
        await f.SettingsAsync();
        var now = f.Host.Clock.GetUtcNow().UtcDateTime;
        var (_, _, oldLeaf) = TestTlsEndpoint.Chain("a.probe.local");
        var (_, _, newLeaf) = TestTlsEndpoint.Chain("a.probe.local");
        var (_, _, dueLeaf) = TestTlsEndpoint.Chain("b.probe.local");
        var (_, _, recentLeaf) = TestTlsEndpoint.Chain("c.probe.local");
        var (_, _, excludedLeaf) = TestTlsEndpoint.Chain("d.probe.local");
        var older = await f.IssuedAsync(oldLeaf);
        var newer = await f.IssuedAsync(newLeaf, renewedFrom: older);
        var due = await f.IssuedAsync(dueLeaf);
        var recent = await f.IssuedAsync(recentLeaf);
        await f.IssuedAsync(excludedLeaf, excluded: true);
        await using (var db = f.Db())
        {
            db.ProbeTargets.Add(new ProbeTarget { CertificateRequestId = due, Name = "b.probe.local", Port = 443, LastCheckedUtc = now.AddHours(-25) });
            db.ProbeTargets.Add(new ProbeTarget { CertificateRequestId = recent, Name = "c.probe.local", Port = 443, LastCheckedUtc = now.AddHours(-1) });
            await db.SaveChangesAsync(Ct);
        }

        await using var scope = f.Host.Services.CreateAsyncScope();
        await Scheduler(f, scope.ServiceProvider).HandleAsync(new BackgroundJob { JobType = WellKnownJobTypes.EndpointProbeSchedule }, Ct);

        await using var check = f.Db();
        var jobs = await check.BackgroundJobs.Where(j => j.JobType == WellKnownJobTypes.EndpointProbe).ToListAsync(Ct);
        Assert.Equal(new[] { $"endpoint-probe:{due.Value}", $"endpoint-probe:{newer.Value}" }.Order(StringComparer.Ordinal),
            jobs.Select(j => j.ConcurrencyKey!).Order(StringComparer.Ordinal));
        Assert.All(jobs, j => Assert.Equal(EndpointProbeScheduleJobHandler.RequestedBy, j.RequestedBy));
        var payload = JsonDocument.Parse(jobs.Single(j => j.ConcurrencyKey == $"endpoint-probe:{newer.Value}").PayloadJson!);
        Assert.Equal(newer.Value.ToString(), payload.RootElement.GetProperty("requestId").GetString());
    }

    [Fact]
    public async Task Scheduler_ALeftoverOldTarget_DoesNotMakeARecentlyProbedCertificateDue()
    {
        await using var f = new ProbeFixture();
        await f.SettingsAsync();
        var now = f.Host.Clock.GetUtcNow().UtcDateTime;
        var (_, _, leaf) = TestTlsEndpoint.Chain("e.probe.local");
        var id = await f.IssuedAsync(leaf);
        await using (var db = f.Db())
        {
            db.ProbeTargets.Add(new ProbeTarget { CertificateRequestId = id, Name = "e.probe.local", Port = 8443, LastCheckedUtc = now.AddDays(-30) });
            db.ProbeTargets.Add(new ProbeTarget { CertificateRequestId = id, Name = "e.probe.local", Port = 443, LastCheckedUtc = now.AddHours(-1) });
            await db.SaveChangesAsync(Ct);
        }

        await using var scope = f.Host.Services.CreateAsyncScope();
        await Scheduler(f, scope.ServiceProvider).HandleAsync(new BackgroundJob { JobType = WellKnownJobTypes.EndpointProbeSchedule }, Ct);

        await using var check = f.Db();
        Assert.False(await check.BackgroundJobs.AnyAsync(j => j.JobType == WellKnownJobTypes.EndpointProbe, Ct));
    }

    [Fact]
    public async Task Scheduler_WhenProbingIsOff_QueuesNothing()
    {
        await using var f = new ProbeFixture();
        await f.SettingsAsync(enabled: false);
        var (_, _, leaf) = TestTlsEndpoint.Chain("a.probe.local");
        await f.IssuedAsync(leaf);

        await using var scope = f.Host.Services.CreateAsyncScope();
        Assert.Equal("probing is off", await Scheduler(f, scope.ServiceProvider)
            .HandleAsync(new BackgroundJob { JobType = WellKnownJobTypes.EndpointProbeSchedule }, Ct));
        await using var db = f.Db();
        Assert.False(await db.BackgroundJobs.AnyAsync(Ct));
    }

    [Fact]
    public async Task Handler_RunsTheRunnerForThePayloadsRequest()
    {
        var (_, intermediate, leaf) = TestTlsEndpoint.Chain("www.probe.local");
        await using var endpoint = TestTlsEndpoint.Serving(leaf, [intermediate]);
        await using var f = new ProbeFixture(new() { ["www.probe.local"] = [IPAddress.Loopback] });
        await f.SettingsAsync(port: endpoint.Port);
        var id = await f.IssuedAsync(leaf);

        await using var scope = f.Host.Services.CreateAsyncScope();
        var handler = new EndpointProbeJobHandler(scope.ServiceProvider.GetRequiredService<ProbeRunner>(),
            Options.Create(f.Options), Options.Create(new BackgroundJobOptions()), f.Host.Clock);
        var result = await handler.HandleAsync(new BackgroundJob
        {
            JobType = WellKnownJobTypes.EndpointProbe, PayloadJson = $$"""{"requestId":"{{id.Value}}"}"""
        }, Ct);

        Assert.Equal("attempts=1, changes=1", result);
        Assert.Equal(1, endpoint.Accepts);
    }

    [Fact]
    public void Schedule_UsesTheCheckInterval_AndAsksWhetherProbingIsOn()
    {
        var schedule = EndpointProbeScheduleJobHandler.Schedule(new EndpointProbeOptions { CheckIntervalMinutes = 7 });
        Assert.Equal(WellKnownJobTypes.EndpointProbeSchedule, schedule.JobType);
        Assert.Equal(TimeSpan.FromMinutes(7), schedule.Interval);
        Assert.NotNull(schedule.IsWanted);
    }

    [Theory]
    [InlineData(30, 20)]
    [InlineData(10, 5)]
    [InlineData(6, 1)]
    [InlineData(3, 1)]
    public void JobBudget_IsBelowTheProcessingTimeout(int processingTimeoutMinutes, int expectedMinutes) =>
        Assert.Equal(TimeSpan.FromMinutes(expectedMinutes), EndpointProbeJobHandler.Budget(processingTimeoutMinutes));
}
