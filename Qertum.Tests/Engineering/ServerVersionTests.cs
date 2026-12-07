using Qertum.ApiService;
using System.Net;
using System.Net.Http.Json;
using Qertum.Services;
using Qertum.Tests.Issuers;

namespace Qertum.Tests.Engineering;

public sealed class ServerVersionTests
{
    [Fact]
    public void DevelopmentBuildDoesNotClaimARelease()
    {
        var version = ServerVersion.FromMetadata("1.0.0+abcdef", isRelease: false, _ => null);
        Assert.Equal("dev", version.Version);
        Assert.Equal("abcdef", version.Commit);
        Assert.Null(version.ReleaseNotes);
    }

    [Fact]
    public void ReleaseUsesOnlyItsOwnNotes()
    {
        var version = ServerVersion.FromMetadata("1.1.0+abcdef", isRelease: true,
            name => name == "1.1.0" ? "## Qertum 1.1.0\nCurrent notes" : "Other notes");
        Assert.Equal("1.1.0", version.Version);
        Assert.Equal("abcdef", version.Commit);
        Assert.Equal("## Qertum 1.1.0\nCurrent notes", version.ReleaseNotes);
    }

    [Fact]
    public void ReleaseWithoutNotesIsRejected()
    {
        Assert.Throws<InvalidOperationException>(() =>
            ServerVersion.FromMetadata("1.1.0+abcdef", isRelease: true, _ => null));
    }

    [Fact]
    public void ReleaseWithWrongNotesIsRejected() => Assert.Throws<InvalidOperationException>(() =>
        ServerVersion.FromMetadata("1.1.0+abcdef", true, _ => "## Qertum 1.0.0\nWrong notes"));

    [Fact]
    public void ReleaseHistoryIsEmbeddedAndSelectsTheExactVersion()
    {
        var assembly = typeof(ServerVersion).Assembly;
        string? Read(string version)
        {
            using var stream = assembly.GetManifestResourceStream($"Qertum.ReleaseNotes.{version}.md");
            if (stream is null) return null;
            using var reader = new StreamReader(stream);
            return reader.ReadToEnd();
        }
        var current = ServerVersion.FromMetadata("1.1.0+abcdef", true, Read);
        Assert.Contains("Qertum 1.1.0", current.ReleaseNotes);
        Assert.Contains("Qertum 1.0.0", Read("1.0.0"));
        Assert.Throws<InvalidOperationException>(() => ServerVersion.FromMetadata("9.9.9+abcdef", true, Read));
    }

    [Fact]
    public async Task VersionEndpointRequiresSignIn()
    {
        await using var host = new IssuerApiHost();
        using var anonymous = host.Anonymous();
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/v1/server-version", TestContext.Current.CancellationToken)).StatusCode);
        using var signedIn = host.Sub("reader", "viewer");
        var version = await signedIn.GetFromJsonAsync<ServerVersionResponse>("/v1/server-version", TestContext.Current.CancellationToken);
        Assert.NotNull(version);
        Assert.Equal("dev", version.Version);
    }
}
