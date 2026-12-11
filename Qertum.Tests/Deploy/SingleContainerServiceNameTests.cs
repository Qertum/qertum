using Qertum.ServiceDefaults;

namespace Qertum.Tests.Deploy;

/// <summary>
/// The single container exports one environment to every process runit starts, so an
/// <c>OTEL_SERVICE_NAME</c> set on the container would give all five the same name and Prometheus
/// would merge their series. Each run script sets its own, the name the process would default to.
/// </summary>
public sealed class SingleContainerServiceNameTests
{
    [Theory]
    [InlineData("identityservice", "Qertum.IdentityService")]
    [InlineData("apiservice", "Qertum.ApiService")]
    [InlineData("webfrontend", "Qertum.Web")]
    [InlineData("acmeservice", "Qertum.AcmeService")]
    [InlineData("queueconsumer", "Qertum.QueueConsumer")]
    public void EveryDotnetRunScript_ExportsItsOwnServiceName(string service, string applicationName)
    {
        var commands = SingleContainerForwardedHeadersTests.Read(Path.Combine("service", service, "run"))
            .Split('\n').Where(line => !line.TrimStart().StartsWith('#')).ToList();
        var expected = $"export OTEL_SERVICE_NAME=\"{service}\"";
        var name = commands.FindIndex(line => line.Trim() == expected);
        var exec = commands.FindIndex(line => line.TrimStart().StartsWith("exec dotnet", StringComparison.Ordinal));

        Assert.Equal(service, OtlpExport.DefaultServiceName(applicationName));
        Assert.True(name >= 0 && name < exec, $"{service}/run must `{expected}` before it starts");
    }
}

/// <summary>
/// Compose reads <c>.env</c> only to fill in <c>${…}</c> values, so a metrics setting there reaches the
/// containers only when the compose file passes it through. Blank means unset, so the default is off.
/// </summary>
public sealed class MetricsSettingsPassThroughTests
{
    [Theory]
    [InlineData("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT")]
    [InlineData("OTEL_EXPORTER_OTLP_METRICS_HEADERS")]
    public void BothComposeFiles_PassTheMetricsSettingFromDotEnv(string key)
    {
        var line = $"{key}: \"${{{key}:-}}\"";
        Assert.Contains(SingleContainerForwardedHeadersTests.Read("docker-compose.yml").Split('\n'), l => l.Trim() == line);
        Assert.Contains(MultiContainerContractTests.Read("docker-compose.yml").Split('\n'), l => l.Trim() == line);
    }
}
