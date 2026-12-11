using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Qertum.QueueConsumer.UpdateCheck;
using Qertum.Services;

namespace Qertum.Tests.UpdateCheck;

public sealed class UpdateCheckJobHandlerTests : IDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly DateTimeOffset T0 = new(2026, 12, 8, 10, 0, 0, TimeSpan.Zero);
    private readonly SharedInMemoryDatabase database = SharedInMemoryDatabase.Create(createSchema: true);
    private readonly FakeTimeProvider clock = new(T0);
    private readonly List<IDisposable> owned = [];

    public void Dispose() { foreach (var o in owned) o.Dispose(); }

    private async Task<(string? Result, ReleaseFeedClientTests.Stub Stub)> RunAsync(Func<HttpRequestMessage, HttpResponseMessage> answer, bool enabled = true)
    {
        await using (var db = database.CreateContext())
        {
            (await db.Settings.SingleAsync(Ct)).CheckForUpdates = enabled;
            await db.SaveChangesAsync(Ct);
        }
        var stub = new ReleaseFeedClientTests.Stub(answer);
        var http = new HttpClient(stub);
        owned.Add(http);
        var feed = new ReleaseFeedClient(http, Options.Create(new UpdateCheckOptions()));
        await using var context = database.CreateContext();
        var handler = new UpdateCheckJobHandler(context, feed, NullLogger<UpdateCheckJobHandler>.Instance, clock);
        return (await handler.HandleAsync(new BackgroundJob { JobType = WellKnownJobTypes.UpdateCheck }, Ct), stub);
    }

    private async Task<UpdateCheckStatus> StoredAsync()
    {
        await using var db = database.CreateContext();
        return await db.UpdateCheckStatus.AsNoTracking().SingleAsync(Ct);
    }

    private static HttpResponseMessage Ok(string tag) =>
        ReleaseFeedClientTests.Json($"[{ReleaseFeedClientTests.Release(tag)}]");

    [Fact]
    public async Task Success_WritesEveryField()
    {
        await RunAsync(_ => Ok("1.3.0"));
        var stored = await StoredAsync();
        Assert.Equal("1.3.0", stored.LatestVersion);
        Assert.Equal("https://github.com/Qertum/qertum/releases/tag/1.3.0", stored.ReleaseUrl);
        Assert.Equal(T0.UtcDateTime, stored.LastAttemptUtc);
        Assert.Equal(T0.UtcDateTime, stored.LastSuccessUtc);
        Assert.Null(stored.LastError);
    }

    [Fact]
    public async Task FailureAfterSuccess_KeepsTheLatest_AndRecordsTheError()
    {
        await RunAsync(_ => Ok("1.3.0"));
        clock.Advance(TimeSpan.FromDays(1));
        var (result, _) = await RunAsync(_ => ReleaseFeedClientTests.Json("", System.Net.HttpStatusCode.BadGateway));

        Assert.Contains("HTTP 502", result);
        var stored = await StoredAsync();
        Assert.Equal("1.3.0", stored.LatestVersion);
        Assert.Equal(T0.UtcDateTime, stored.LastSuccessUtc);
        Assert.Equal(T0.AddDays(1).UtcDateTime, stored.LastAttemptUtc);
        Assert.Equal("HTTP 502", stored.LastError);
    }

    [Fact]
    public async Task SwitchedOff_MakesNoRequest()
    {
        var (result, stub) = await RunAsync(_ => Ok("1.3.0"), enabled: false);
        Assert.Equal(UpdateCheckJobHandler.DisabledResult, result);
        Assert.Empty(stub.Requests);
    }

    [Fact]
    public void StoredErrors_AreCleanedAndBounded()
    {
        var cleaned = UpdateCheckJobHandler.CleanError("bad\nline\u0007" + new string('x', 300));
        Assert.Equal(UpdateCheckStatus.MaxErrorLength, cleaned.Length);
        Assert.DoesNotContain(cleaned, char.IsControl);
        Assert.StartsWith("bad line", cleaned);
    }

    [Theory]
    [InlineData("http://api.github.com/repos/Qertum/qertum/releases", 24)]
    [InlineData("/repos/Qertum/qertum/releases", 24)]
    [InlineData("", 24)]
    [InlineData("https://api.github.com/repos/Qertum/qertum/releases", 0)]
    [InlineData("https://api.github.com/repos/Qertum/qertum/releases", 169)]
    public void OptionsValidator_RefusesBadValues(string feedUrl, int hours) =>
        Assert.NotNull(UpdateCheckOptions.Problem(new UpdateCheckOptions { FeedUrl = feedUrl, IntervalHours = hours }));

    [Fact]
    public void OptionsValidator_AcceptsTheDefaults() => Assert.Null(UpdateCheckOptions.Problem(new UpdateCheckOptions()));
}
