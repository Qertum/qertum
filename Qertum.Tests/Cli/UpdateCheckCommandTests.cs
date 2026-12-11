using System.Text.Json;
using Qertum.Cli.Commands;
using Qertum.Services;

namespace Qertum.Tests.Cli;

public sealed class UpdateCheckCommandTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly DateTime T0 = new(2026, 12, 7, 10, 0, 0, DateTimeKind.Utc);

    [Theory]
    [InlineData(UpdateCheckState.Disabled, null, null, "Update: disabled")]
    [InlineData(UpdateCheckState.Development, "1.3.0", null, "Update: development")]
    [InlineData(UpdateCheckState.UpToDate, "1.2.0", null, "Update: up-to-date (latest 1.2.0)")]
    [InlineData(UpdateCheckState.UpdateAvailable, "1.3.0", null, "Update: update-available (latest 1.3.0)")]
    [InlineData(UpdateCheckState.Unreachable, null, null, "Update: unreachable (last success never)")]
    [InlineData(UpdateCheckState.Unreachable, "1.2.0", true, "Update: unreachable (last success 2026-12-07 10:00 UTC)")]
    public void UpdateLine_PerState(UpdateCheckState state, string? latest, bool? succeeded, string expected) =>
        Assert.Equal(expected, VersionCommands.UpdateLine(new UpdateCheckInfo(state, latest, null, succeeded == true ? T0 : null, T0, null)));

    private static async Task<(int Exit, string Out, string Err)> RunAsync(bool json, ServerVersionResponse? server)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await VersionCommands.RunAsync("1.2.0", json, _ => Task.FromResult(server), output, error, Ct);
        return (exit, output.ToString(), error.ToString());
    }

    [Fact]
    public async Task Version_PrintsTheUpdateLine_WithoutChangingTheExitCode()
    {
        var (exit, text, _) = await RunAsync(false, new ServerVersionResponse("1.2.0", "abc", null)
        {
            Update = new UpdateCheckInfo(UpdateCheckState.UpdateAvailable, "1.3.0", null, T0, T0, null)
        });
        Assert.Equal(0, exit);
        Assert.Contains("Update: update-available (latest 1.3.0)", text);
    }

    [Fact]
    public async Task Version_Json_CarriesTheUpdateObject()
    {
        var (_, text, _) = await RunAsync(true, new ServerVersionResponse("1.2.0", "abc", null)
        {
            Update = new UpdateCheckInfo(UpdateCheckState.UpToDate, "1.2.0", null, T0, T0, null)
        });
        using var doc = JsonDocument.Parse(text);
        Assert.Equal("UpToDate", doc.RootElement.GetProperty("update").GetProperty("state").GetString());
    }

    [Fact]
    public async Task Version_Json_HasANullUpdate_WhenTheServerIsUnavailable()
    {
        var (_, text, _) = await RunAsync(true, null);
        using var doc = JsonDocument.Parse(text);
        Assert.Equal(JsonValueKind.Null, doc.RootElement.GetProperty("update").ValueKind);
    }

    [Theory]
    [InlineData("on", true)]
    [InlineData("ON", true)]
    [InlineData("off", false)]
    [InlineData("yes", null)]
    [InlineData("1", null)]
    [InlineData("true", null)]
    [InlineData(null, null)]
    public void ParseOnOff_AcceptsOnlyOnAndOff(string? text, bool? expected) =>
        Assert.Equal(expected, CaCommands.ParseOnOff(text));
}
