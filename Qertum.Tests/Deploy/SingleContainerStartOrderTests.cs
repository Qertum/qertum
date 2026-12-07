namespace Qertum.Tests.Deploy;

/// <summary>
/// The single container's half of the start-order rule the AppHost (<c>WaitFor(apiService)</c>) and the
/// multi-container compose file (<c>depends_on: apiservice: service_healthy</c>) already enforce: the CA hosts that
/// share the database start only after the API, which creates and migrates it before it listens on 8082. runit starts
/// every service at once, so without the wait ACME opened the database on a fresh volume before its tables existed
/// and some of its connections kept failing with "no such table" after the API had created them.
/// </summary>
public sealed class SingleContainerStartOrderTests
{
    private const string WaitForApi = "/dev/tcp/127.0.0.1/8082";

    [Theory]
    [InlineData("acmeservice")]
    [InlineData("queueconsumer")]
    public void DatabaseHosts_WaitForTheApiBeforeTheyStart(string service)
    {
        var commands = Commands(service);
        var wait = commands.FindIndex(line => line.Contains(WaitForApi, StringComparison.Ordinal));
        var exec = commands.FindIndex(line => line.TrimStart().StartsWith("exec dotnet", StringComparison.Ordinal));

        Assert.True(exec >= 0, $"{service}/run must exec its dll");
        Assert.True(wait >= 0 && wait < exec, $"{service}/run must wait for the API on {WaitForApi} before it starts");
    }

    [Theory]
    [InlineData("apiservice")]
    [InlineData("identityservice")]
    [InlineData("webfrontend")]
    public void ServicesTheApiNeedsOrThatOwnNoDatabase_StartAtOnce(string service)
    {
        // The API waiting on itself would never start; identity and web hold none of the CA database.
        Assert.DoesNotContain(Commands(service), line => line.Contains(WaitForApi, StringComparison.Ordinal));
    }

    private static List<string> Commands(string service) =>
        SingleContainerForwardedHeadersTests.Read(Path.Combine("service", service, "run"))
            .Split('\n').Where(line => !line.TrimStart().StartsWith('#')).ToList();
}
