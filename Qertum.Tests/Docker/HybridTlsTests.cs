using Qertum.Tests.IdpInterop;

namespace Qertum.Tests.Docker;

/// <summary>The shipped OpenSSL policy with the image's own OpenSSL: hybrid peers connect, classical ones are refused, both ways.</summary>
public sealed class HybridTlsTests
{
    private const string Script = """
        cd /tmp
        openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 1 -subj /CN=localhost 2>/dev/null || exit 9
        OPENSSL_CONF=/policy.cnf openssl s_server -accept 4431 -cert c.pem -key k.pem -quiet >/dev/null 2>&1 &
        openssl s_server -accept 4432 -cert c.pem -key k.pem -groups X25519 -quiet >/dev/null 2>&1 &
        sleep 2
        try() { if o=$(openssl s_client -connect "localhost:$2" $3 </dev/null 2>/dev/null); then echo "$1=$(echo "$o" | sed -n 's/^Negotiated TLS1.3 group: //p')"; else echo "$1=refused"; fi; }
        try default 4431
        try classical 4431 "-tls1_3 -groups X25519"
        try tls12 4431 -tls1_2
        export OPENSSL_CONF=/policy.cnf
        try outgoing-hybrid 4431
        try outgoing-classical 4432
        """;

    [Fact(Timeout = 1_500_000)]
    public async Task ThePolicyFile_AcceptsOnlyHybridPeers()
    {
        if (!await DockerContainer.IsAvailableAsync()) Assert.Skip("Docker is not available.");
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "Qertum.sln"))) root = root.Parent;
        var policy = await File.ReadAllTextAsync(Path.Combine(root!.FullName, "deploy", "multi-container", "openssl-hybrid.cnf"),
            TestContext.Current.CancellationToken);

        // Passed as text: a CI job container cannot bind-mount its own files into a sibling container.
        var (exit, output) = await DockerContainer.RunAsync(TimeSpan.FromMinutes(2), "run", "--rm", "--user", "0", "-e", "POLICY=" + policy,
            "--entrypoint", "sh", await SingleContainerLanAddressTests.ImageAsync(), "-c", "printf '%s\n' \"$POLICY\" > /policy.cnf\n" + Script);

        Assert.True(exit == 0, output);
        Assert.Equal(["default=X25519MLKEM768", "classical=refused", "tls12=refused", "outgoing-hybrid=X25519MLKEM768", "outgoing-classical=refused"],
            output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Where(l => l.Contains('=')));
    }
}
