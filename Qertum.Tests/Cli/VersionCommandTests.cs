using Qertum.Cli.Commands;
using System.Text.Json;
using Qertum.Services;

namespace Qertum.Tests.Cli;

public sealed class VersionCommandTests
{
    [Theory]
    [InlineData("1.1.0+abc", "1.1.9", false)]
    [InlineData("1.1.0", "1.2.0", true)]
    [InlineData("1.1.0", "2.1.0", true)]
    [InlineData("dev", "1.1.0", null)]
    [InlineData("1.1.0", "1.1.0-rc1", null)]
    [InlineData("1.1.0.4", "1.2.0", null)]
    public void CompareVersions(string client, string server, bool? expected) =>
        Assert.Equal(expected, VersionCommands.Compare(client, server));

    [Fact]
    public async Task LoggedOutJsonHasNoServerAndSucceeds()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await VersionCommands.RunAsync("1.1.0", true, null, output, error, TestContext.Current.CancellationToken);
        using var json = JsonDocument.Parse(output.ToString());
        Assert.Equal(0, exit);
        Assert.Equal("not-signed-in", json.RootElement.GetProperty("serverStatus").GetString());
        Assert.Equal(JsonValueKind.Null, json.RootElement.GetProperty("server").ValueKind);
    }

    [Fact]
    public async Task SignedInJsonIncludesMismatchWithoutReleaseNotes()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await VersionCommands.RunAsync("1.1.0", true,
            _ => Task.FromResult<ServerVersionResponse?>(new("1.2.0", "abc", "notes")), output, error,
            TestContext.Current.CancellationToken);
        using var json = JsonDocument.Parse(output.ToString());
        Assert.Equal(0, exit);
        Assert.True(json.RootElement.GetProperty("majorMinorMismatch").GetBoolean());
        Assert.Equal("1.2.0", json.RootElement.GetProperty("server").GetProperty("version").GetString());
        Assert.DoesNotContain("notes", output.ToString());
    }

    [Fact]
    public async Task ApiFailureStillProducesValidJsonAndFails()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await VersionCommands.RunAsync("1.1.0", true,
            _ => Task.FromException<ServerVersionResponse?>(new HttpRequestException("offline")), output, error,
            TestContext.Current.CancellationToken);
        using var json = JsonDocument.Parse(output.ToString());
        Assert.Equal(1, exit);
        Assert.Equal("unavailable", json.RootElement.GetProperty("serverStatus").GetString());
        Assert.Contains("offline", error.ToString());
    }

    [Fact]
    public async Task InvalidApiJsonStillProducesValidJsonAndFails()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await VersionCommands.RunAsync("1.1.0", true,
            _ => Task.FromException<ServerVersionResponse?>(new JsonException("invalid response")), output, error,
            TestContext.Current.CancellationToken);
        using var json = JsonDocument.Parse(output.ToString());
        Assert.Equal(1, exit);
        Assert.Equal("unavailable", json.RootElement.GetProperty("serverStatus").GetString());
    }

    [Fact]
    public async Task TextWarnsWhenMajorOrMinorDiffers()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await VersionCommands.RunAsync("1.1.0", false,
            _ => Task.FromResult<ServerVersionResponse?>(new("1.2.0", "abc", null)), output, error,
            TestContext.Current.CancellationToken);
        Assert.Equal(0, exit);
        Assert.Contains("Server: 1.2.0 (abc)", output.ToString());
        Assert.Contains("major or minor", error.ToString());
    }
}
