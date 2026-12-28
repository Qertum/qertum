using Qertum.Services;
using Qertum.Services.Notices;

namespace Qertum.Tests;

/// <summary>
/// <see cref="NoticeKind.RenewalNotDeployed"/>: a renewal of a certificate that was seen deployed is issued, is not seen
/// deployed itself, and the old certificate is within <see cref="NoticesOptions.RenewalNotDeployedDays"/> of expiry.
/// </summary>
public sealed class NoticeRenewalNotDeployedTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static async Task SeenAsync(NoticeTestHost host, CertificateRequest request,
        DeploymentObservationSource source = DeploymentObservationSource.Probe, string address = "10.0.0.5")
    {
        host.Db.DeploymentObservations.Add(new DeploymentObservation
        {
            CertificateRequestId = request.Id, Source = source, Address = source == DeploymentObservationSource.Retrieved ? null : address,
            Identifier = "www.contoso.local", FirstSeenUtc = host.Now, LastSeenUtc = host.Now
        });
        await host.Db.SaveChangesAsync(Ct);
    }

    /// <summary>A renewal of <paramref name="source"/>, valid for a year, signed at <paramref name="issuedHoursAgo"/> (default: when created, past the default grace).</summary>
    private static async Task<CertificateRequest> IssuedRenewalAsync(NoticeTestHost host, CertificateRequest source,
        double createdHoursAgo = 48, double? issuedHoursAgo = null)
    {
        var renewal = await host.RenewalAsync(source, CertificateRequestStatus.Issued, createdHoursAgo: createdHoursAgo);
        renewal.ValidFrom = host.Now.AddHours(-(issuedHoursAgo ?? createdHoursAgo)) - CertificateGenerator.LeafBackdate;
        renewal.ValidTo = host.Now.AddDays(365);
        await host.Db.SaveChangesAsync(Ct);
        return renewal;
    }

    private static async Task<(CertificateRequest Old, CertificateRequest Renewal)> TrackedRenewalAsync(NoticeTestHost host, double oldValidInDays = 6,
        double createdHoursAgo = 48, double? issuedHoursAgo = null)
    {
        var old = await host.IssuedAsync("www.contoso.local", validInDays: oldValidInDays);
        await SeenAsync(host, old);
        return (old, await IssuedRenewalAsync(host, old, createdHoursAgo, issuedHoursAgo));
    }

    [Fact]
    public async Task IsRaised_ForTheRenewal_WhenTheOldOneIsWithinSevenDays_AndWasSeenDeployed()
    {
        await using var host = await NoticeTestHost.CreateAsync();
        var (old, renewal) = await TrackedRenewalAsync(host, oldValidInDays: 6.5);

        await host.SweepAsync();

        var notice = Assert.Single(await host.NoticesAsync());
        Assert.Equal((NoticeKind.RenewalNotDeployed, 1, renewal.Id, (CertificateRequestId?)old.Id),
            (notice.Kind, notice.Step, notice.RequestId, notice.SourceRequestId));
        var sent = Assert.Single(host.Webhooks.Events);
        Assert.Equal(WellKnownWebhookEvents.RenewalNotDeployed, sent.EventType);
        Assert.Equal("7", sent.Fields!["daysLeft"]);          // the old certificate's expiry
        Assert.Equal(renewal.Id.ToString(), sent.Fields["renewalId"]);
        Assert.Contains(host.Audit.Entries, e => e.Action == "NoticeRaised" && e.Detail == "RenewalNotDeployed step 1");
    }

    [Fact]
    public async Task IsNotRaised_WhenTheOldOneIsFurtherOut_ThanTheConfiguredDays()
    {
        await using var host = await NoticeTestHost.CreateAsync();
        await TrackedRenewalAsync(host, oldValidInDays: 8);
        await host.SweepAsync();
        Assert.Empty(await host.NoticesAsync());

        await using var wider = await NoticeTestHost.CreateAsync(new NoticesOptions { RenewalNotDeployedDays = 14 });
        await TrackedRenewalAsync(wider, oldValidInDays: 8);
        await wider.SweepAsync();
        Assert.Equal(NoticeKind.RenewalNotDeployed, Assert.Single(await wider.NoticesAsync()).Kind);
    }

    [Fact]
    public async Task IsNotRaised_WhenTheOldOneWasNeverSeenDeployed()
    {
        await using var host = await NoticeTestHost.CreateAsync();
        var old = await host.IssuedAsync("www.contoso.local", validInDays: 3);
        // Issuance addresses and downloads are not deployment.
        await SeenAsync(host, old, DeploymentObservationSource.EstPeer);
        await SeenAsync(host, old, DeploymentObservationSource.AcmeValidation, "10.0.0.6");
        await SeenAsync(host, old, DeploymentObservationSource.Retrieved);
        await IssuedRenewalAsync(host, old);

        await host.SweepAsync();

        Assert.Empty(await host.NoticesAsync());
    }

    [Fact]
    public async Task IsNotRaised_WhenTheRenewalWasReportedInstalled()
    {
        await using var host = await NoticeTestHost.CreateAsync();
        var (_, renewal) = await TrackedRenewalAsync(host);
        await SeenAsync(host, renewal, DeploymentObservationSource.Acknowledgement);

        await host.SweepAsync();

        Assert.Empty(await host.NoticesAsync());
    }

    [Fact]
    public async Task Resolves_OnceTheRenewalIsSeenServed()
    {
        await using var host = await NoticeTestHost.CreateAsync();
        var (_, renewal) = await TrackedRenewalAsync(host);
        await host.SweepAsync();

        await SeenAsync(host, renewal);
        await host.SweepAsync();

        Assert.Equal(NoticeStatus.Resolved, Assert.Single(await host.NoticesAsync()).Status);
    }

    [Fact]
    public async Task IsRaised_WhenTheOldOneWasRevokedAsSuperseded()
    {
        await using var host = await NoticeTestHost.CreateAsync();
        var (old, _) = await TrackedRenewalAsync(host);
        await host.SetStatusAsync(old, CertificateRequestStatus.Revoked);

        await host.SweepAsync();

        Assert.Equal(NoticeKind.RenewalNotDeployed, Assert.Single(await host.NoticesAsync()).Kind);
    }

    [Fact]
    public async Task IsNotRaised_ForARenewalThatIsNotIssued()
    {
        await using var host = await NoticeTestHost.CreateAsync();
        var old = await host.IssuedAsync("www.contoso.local", validInDays: 5);
        await SeenAsync(host, old);
        await host.RenewalAsync(old, CertificateRequestStatus.Approved);

        await host.SweepAsync();

        Assert.DoesNotContain(await host.NoticesAsync(), n => n.Kind == NoticeKind.RenewalNotDeployed);
    }

    [Fact]
    public async Task ANewerIssuedRenewal_TakesOver()
    {
        await using var host = await NoticeTestHost.CreateAsync();
        var (old, first) = await TrackedRenewalAsync(host);
        await host.SweepAsync();

        var second = await IssuedRenewalAsync(host, old, createdHoursAgo: 0);
        await host.SweepAsync();
        Assert.Equal(NoticeStatus.Resolved, Assert.Single(await host.NoticesAsync()).Status);   // the newer one has its own grace

        host.Clock.Advance(TimeSpan.FromHours(26));
        await host.SweepAsync();

        var notices = await host.NoticesAsync();
        Assert.Equal(NoticeStatus.Resolved, notices.Single(n => n.RequestId == first.Id).Status);
        Assert.Equal(NoticeStatus.Open, notices.Single(n => n.RequestId == second.Id).Status);
    }

    [Fact]
    public async Task Resolves_OnceTheOldOneIsExpiredPastTheGrace()
    {
        await using var host = await NoticeTestHost.CreateAsync();
        await TrackedRenewalAsync(host, oldValidInDays: 1);
        await host.SweepAsync();

        host.Clock.Advance(TimeSpan.FromDays(1 + NoticeRules.ExpiredGraceDays + 1));
        await host.SweepAsync();

        Assert.Equal(NoticeStatus.Resolved, Assert.Single(await host.NoticesAsync(), n => n.Kind == NoticeKind.RenewalNotDeployed).Status);
    }

    [Fact]
    public async Task WaitsForTheGrace_AfterIssuance_ThenRaisesOnce()
    {
        await using var host = await NoticeTestHost.CreateAsync();
        await TrackedRenewalAsync(host, oldValidInDays: 6, createdHoursAgo: 0);

        host.Clock.Advance(TimeSpan.FromHours(26) - TimeSpan.FromMinutes(1));
        await host.SweepAsync();
        Assert.Empty(await host.NoticesAsync());

        host.Clock.Advance(TimeSpan.FromMinutes(1));
        await host.SweepAsync();
        await host.SweepAsync();
        Assert.Single(await host.NoticesAsync());
        Assert.Single(host.Webhooks.Events);
    }

    [Fact]
    public async Task EvidenceDuringTheGrace_RaisesNothing()
    {
        await using var host = await NoticeTestHost.CreateAsync();
        var (_, renewal) = await TrackedRenewalAsync(host, createdHoursAgo: 0);
        await host.SweepAsync();
        await SeenAsync(host, renewal, DeploymentObservationSource.Acknowledgement);

        host.Clock.Advance(TimeSpan.FromDays(3));
        await host.SweepAsync();

        Assert.DoesNotContain(await host.NoticesAsync(), n => n.Kind == NoticeKind.RenewalNotDeployed);
    }

    [Fact]
    public async Task TheGrace_StartsAtSigning_NotAtTheRequest()
    {
        await using var host = await NoticeTestHost.CreateAsync();
        await TrackedRenewalAsync(host, createdHoursAgo: 200, issuedHoursAgo: 1);   // approved late

        await host.SweepAsync();
        Assert.Empty(await host.NoticesAsync());

        host.Clock.Advance(TimeSpan.FromHours(25));
        await host.SweepAsync();
        Assert.Single(await host.NoticesAsync());
    }

    [Fact]
    public async Task ALateRenewal_WaitsAtMostHalfOfWhatTheOldOneHadLeft()
    {
        await using var host = await NoticeTestHost.CreateAsync();
        await TrackedRenewalAsync(host, oldValidInDays: 0.5, createdHoursAgo: 0);

        host.Clock.Advance(TimeSpan.FromHours(5.9));
        await host.SweepAsync();
        Assert.Empty(await host.NoticesAsync());

        host.Clock.Advance(TimeSpan.FromHours(0.1));
        await host.SweepAsync();
        Assert.Equal(NoticeKind.RenewalNotDeployed, Assert.Single(await host.NoticesAsync()).Kind);
    }

    [Theory]
    [InlineData(true, 6)]
    [InlineData(false, -1)]
    public async Task ARevokedOrExpiredOldOne_RaisesWithoutDelay(bool revoked, double oldValidInDays)
    {
        await using var host = await NoticeTestHost.CreateAsync();
        var (old, _) = await TrackedRenewalAsync(host, oldValidInDays, createdHoursAgo: 0);
        if (revoked) await host.SetStatusAsync(old, CertificateRequestStatus.Revoked);

        await host.SweepAsync();

        Assert.Equal(NoticeKind.RenewalNotDeployed, Assert.Single(await host.NoticesAsync()).Kind);
    }

    [Fact]
    public async Task ZeroGrace_RaisesAtTheNextSweep()
    {
        await using var host = await NoticeTestHost.CreateAsync(new NoticesOptions { RenewalNotDeployedGraceHours = 0 });
        await TrackedRenewalAsync(host, createdHoursAgo: 0);

        await host.SweepAsync();

        Assert.Single(await host.NoticesAsync());
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(721)]
    public void RenewalNotDeployedGraceHours_OutsideZeroTo720_IsRefused(int hours) =>
        Assert.Equal("Notices:RenewalNotDeployedGraceHours must be between 0 and 720.",
            NoticeRules.Check(new NoticesOptions { RenewalNotDeployedGraceHours = hours }));

    [Theory]
    [InlineData(0)]
    [InlineData(366)]
    public void RenewalNotDeployedDays_OutsideOneTo365_IsRefused(int days) =>
        Assert.Equal("Notices:RenewalNotDeployedDays must be between 1 and 365.",
            NoticeRules.Check(new NoticesOptions { RenewalNotDeployedDays = days }));
}
