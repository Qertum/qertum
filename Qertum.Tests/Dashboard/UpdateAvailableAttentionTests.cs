using Qertum.Services;
using Qertum.Services.Dashboard;

namespace Qertum.Tests.Dashboard;

public sealed class UpdateAvailableAttentionTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly DateTimeOffset Now = new(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
    private static FixedTimeProvider Clock => new(Now);

    private static async Task<AttentionReport> ReportAsync(bool enabled, string latest, string running = "1.2.0",
        bool failedSince = false, AttentionAccess? access = null)
    {
        await using var scope = await AttentionTestDb.CreateAsync(Ct);
        scope.Db.Settings.Add(new CaSettings { Id = 1, CheckForUpdates = enabled });
        scope.Db.UpdateCheckStatus.Add(new UpdateCheckStatus
        {
            LatestVersion = latest,
            LastSuccessUtc = Now.UtcDateTime.AddHours(-2),
            LastAttemptUtc = failedSince ? Now.UtcDateTime.AddHours(-1) : Now.UtcDateTime.AddHours(-2),
            LastError = failedSince ? "timed out" : null
        });
        await scope.Db.SaveChangesAsync(Ct);
        return await scope.CreateService(Clock, runningVersion: new ServerVersionResponse(running, "abc", null))
            .GetReportAsync(access ?? AttentionAccessFor.Everything, Ct);
    }

    [Fact]
    public async Task ASettingsEditor_SeesANewerRelease()
    {
        var report = await ReportAsync(enabled: true, latest: "1.3.0");
        var item = Assert.Single(report.Items, i => i.Kind == AttentionKind.UpdateAvailable);
        Assert.Equal(AttentionSeverity.Warning, item.Severity);
        Assert.Equal(1, item.Count);
        Assert.Equal("Qertum 1.3.0 is available", item.Title);
        Assert.Contains("1.2.0", item.Explanation);
        Assert.Equal("/about", item.ActionHref);
    }

    [Fact]
    public async Task AViewer_HasItWithheld()
    {
        var report = await ReportAsync(enabled: true, latest: "1.3.0", access: AttentionAccessFor.ViewerOnly);
        Assert.DoesNotContain(report.Items, i => i.Kind == AttentionKind.UpdateAvailable);
        Assert.Contains(AttentionKind.UpdateAvailable, report.WithheldKinds);
    }

    [Theory]
    [InlineData(false, "1.3.0", "1.2.0", false)] // switched off
    [InlineData(true, "1.3.0", "dev", false)]    // development build
    [InlineData(true, "1.3.0", "1.2.0", true)]   // last attempt failed: unreachable
    [InlineData(true, "1.2.0", "1.2.0", false)]  // up to date
    public async Task NoItem_UnlessAnUpdateIsAvailable(bool enabled, string latest, string running, bool failedSince)
    {
        var report = await ReportAsync(enabled, latest, running, failedSince);
        Assert.DoesNotContain(report.Items, i => i.Kind == AttentionKind.UpdateAvailable);
        Assert.DoesNotContain(AttentionKind.UpdateAvailable, report.UnavailableKinds);
    }
}
