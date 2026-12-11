using Microsoft.EntityFrameworkCore;
using Qertum.Services;
using Qertum.Services.UpdateCheck;

namespace Qertum.Tests.UpdateCheck;

public sealed class UpdateCheckStateReaderTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly DateTime T0 = new(2026, 12, 8, 10, 0, 0, DateTimeKind.Utc);
    private readonly SharedInMemoryDatabase database = SharedInMemoryDatabase.Create(createSchema: true);

    private async Task<UpdateCheckInfo> ReadAsync(bool enabled, UpdateCheckStatus? status, string running = "1.2.0")
    {
        await using (var db = database.CreateContext())
        {
            var settings = await db.Settings.SingleAsync(Ct);
            settings.CheckForUpdates = enabled;
            if (status is not null) db.UpdateCheckStatus.Add(status);
            await db.SaveChangesAsync(Ct);
        }
        await using var read = database.CreateContext();
        return await new UpdateCheckStateReader(read).ReadAsync(running, Ct);
    }

    private static UpdateCheckStatus Succeeded(string latest) => new()
    {
        LatestVersion = latest, ReleaseUrl = "https://github.com/Qertum/qertum/releases/tag/" + latest,
        LastAttemptUtc = T0, LastSuccessUtc = T0
    };

    [Fact]
    public async Task Disabled_WhenSwitchOff_EvenWithStoredNewerVersion()
    {
        var info = await ReadAsync(false, Succeeded("9.0.0"));
        Assert.Equal(new UpdateCheckInfo(UpdateCheckState.Disabled, null, null, null, null, null), info);
    }

    [Fact]
    public async Task Development_ForDevBuild()
    {
        var info = await ReadAsync(true, Succeeded("9.0.0"), running: "dev");
        Assert.Equal(UpdateCheckState.Development, info.State);
        Assert.Equal("9.0.0", info.LatestVersion);
    }

    [Fact]
    public async Task Unreachable_WhenNeverSucceeded()
    {
        var info = await ReadAsync(true, null);
        Assert.Equal(UpdateCheckState.Unreachable, info.State);
        Assert.Null(info.LastSuccessUtc);
    }

    [Fact]
    public async Task Unreachable_WhenLastAttemptFailedAfterSuccess_KeepsLatest()
    {
        var status = Succeeded("1.3.0");
        status.LastAttemptUtc = T0.AddDays(1);
        status.LastError = "timed out";
        var info = await ReadAsync(true, status);
        Assert.Equal(UpdateCheckState.Unreachable, info.State);
        Assert.Equal("1.3.0", info.LatestVersion);
        Assert.Equal("timed out", info.LastError);
        Assert.Equal(T0, info.LastSuccessUtc);
    }

    [Fact]
    public async Task UpdateAvailable_WhenNewer()
    {
        var info = await ReadAsync(true, Succeeded("1.10.0"));
        Assert.Equal(UpdateCheckState.UpdateAvailable, info.State);
        Assert.Equal("https://github.com/Qertum/qertum/releases/tag/1.10.0", info.ReleaseUrl);
    }

    [Fact]
    public async Task UpToDate_WhenEqual() =>
        Assert.Equal(UpdateCheckState.UpToDate, (await ReadAsync(true, Succeeded("1.2.0"))).State);

    [Fact]
    public async Task UpToDate_WhenRunningIsNewer() =>
        Assert.Equal(UpdateCheckState.UpToDate, (await ReadAsync(true, Succeeded("1.1.9"))).State);

    [Fact]
    public async Task Prerelease_RunningRc_SeesFinalAsNewer() =>
        Assert.Equal(UpdateCheckState.UpdateAvailable, (await ReadAsync(true, Succeeded("1.2.0"), running: "1.2.0-rc1")).State);

    [Fact]
    public async Task ReadingNeverCreatesTheSettingsRow()
    {
        await using (var db = database.CreateContext())
            await db.Settings.ExecuteDeleteAsync(Ct);
        await using var read = database.CreateContext();
        var info = await new UpdateCheckStateReader(read).ReadAsync("1.2.0", Ct);
        Assert.Equal(UpdateCheckState.Disabled, info.State);
        Assert.False(await read.Settings.AnyAsync(Ct));
    }
}
