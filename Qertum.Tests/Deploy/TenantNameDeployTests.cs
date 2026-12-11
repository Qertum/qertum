namespace Qertum.Tests.Deploy;

/// <summary>
/// QERTUM_TENANT_NAME and QERTUM_TENANT_NAME_LINK reach the web host as Tenant:Name and Tenant:Link in both
/// layouts. Unset stays empty, so the dashboard shows nothing extra.
/// </summary>
public sealed class TenantNameDeployTests
{
    [Theory]
    [InlineData("single-container")]
    [InlineData("multi-container")]
    public void Entrypoint_MapsTheTenantVariables(string deployDir)
    {
        var text = File.ReadAllText(Path.Combine(DeployDir(), deployDir, "entrypoint.sh"));
        Assert.Contains("export Tenant__Name=\"${QERTUM_TENANT_NAME:-}\"", text, StringComparison.Ordinal);
        Assert.Contains("export Tenant__Link=\"${QERTUM_TENANT_NAME_LINK:-}\"", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Entrypoint_LeavesTheTenantEmptyWhenUnset() =>
        Assert.Equal("|", MultiContainerContractTests.RunSh(
            "export Tenant__Name=\"${QERTUM_TENANT_NAME:-}\"\nexport Tenant__Link=\"${QERTUM_TENANT_NAME_LINK:-}\"\n" +
            "printf %s \"${Tenant__Name}|${Tenant__Link}\""));

    [Theory]
    [InlineData("single-container", "    environment:\n")]
    [InlineData("multi-container", "  environment: &qertum-env\n")]
    public void Compose_PassesTheTenantVariablesToTheWebHost(string deployDir, string block)
    {
        var compose = File.ReadAllText(Path.Combine(DeployDir(), deployDir, "docker-compose.yml"));
        var start = compose.IndexOf(block, StringComparison.Ordinal);
        Assert.True(start >= 0, $"{deployDir}: environment block missing");
        var indent = block.TakeWhile(c => c == ' ').Count() + 2;
        var entries = compose[(start + block.Length)..].Split('\n')
            .TakeWhile(line => line.Length == 0 || line.TakeWhile(c => c == ' ').Count() >= indent)
            .ToList();
        Assert.Contains(entries, line => line.TrimStart().StartsWith("QERTUM_TENANT_NAME: \"${QERTUM_TENANT_NAME:-}\"", StringComparison.Ordinal)
                                         || line.TrimStart().StartsWith("QERTUM_TENANT_NAME: ${QERTUM_TENANT_NAME:-}", StringComparison.Ordinal));
        Assert.Contains(entries, line => line.TrimStart().StartsWith("QERTUM_TENANT_NAME_LINK: \"${QERTUM_TENANT_NAME_LINK:-}\"", StringComparison.Ordinal)
                                         || line.TrimStart().StartsWith("QERTUM_TENANT_NAME_LINK: ${QERTUM_TENANT_NAME_LINK:-}", StringComparison.Ordinal));
    }

    private static string DeployDir()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var path = Path.Combine(dir.FullName, "deploy");
            if (Directory.Exists(Path.Combine(path, "multi-container")))
                return path;
        }

        throw new DirectoryNotFoundException("deploy");
    }
}
