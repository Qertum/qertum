using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Aspire.Hosting.Testing;
using Microsoft.EntityFrameworkCore;
using Qertum.Cli.Commands;
using Qertum.Services;
using Qertum.Tests.Deployment;
using CertificateRequest = Qertum.Services.CertificateRequest;

namespace Qertum.Tests.Aspire;

/// <summary>The agent against the running stack, with its own client credentials, through an HTTP proxy that can be switched off.</summary>
[Collection("AspireIntegration")]
public sealed class AgentIntegrationTests(AspireIntegrationFixture fixture) : IDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private readonly string _folder = Directory.CreateTempSubdirectory("qca-agent-it-").FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private string WriteConfig(int endpointPort, int proxyPort, string secret)
    {
        File.WriteAllText(Path.Combine(_folder, "secret"), secret);
        var path = Path.Combine(_folder, "agent.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new
        {
            apiUrl = fixture.App.GetEndpoint("apiservice", "http"), identityUrl = fixture.App.GetEndpoint("identityservice", "http"),
            clientId = "qertum-test-m2m", clientSecretFile = "secret", stateDirectory = "state", proxy = $"http://127.0.0.1:{proxyPort}",
            targets = new[] { new { endpoint = $"127.0.0.1:{endpointPort}", name = "127.0.0.1", address = "192.0.2.77" } }
        }));
        return path;
    }

    private static async Task<(int Exit, string Output)> OnceAsync(string config)
    {
        using var output = new StringWriter();
        return (await AgentCommands.RunAsync(config, once: true, output, output, Ct), output.ToString());
    }

    [Fact(DisplayName = "IT-AGENT-001")]
    public async Task TheAgent_ReportsThroughAProxy_QueuesWhileItIsDown_AndStopsWithARevokedCredential()
    {
        var api = fixture.ApiClientAsAdmin;
        var created = await api.PostAsJsonAsync("/v1/certificate-requests",
            new { CommonName = TestHelpers.UniqueCN(), Type = "WebServer", PropertiesJson = """{"ipAddresses":["127.0.0.1"]}""" }, Ct);
        created.EnsureSuccessStatusCode();
        var id = (await created.Content.ReadFromJsonAsync<CertificateRequest>(Ct))!.Id;
        (await api.PostAsync($"/v1/certificate-requests/{id}/approve", null, Ct)).EnsureSuccessStatusCode();
        await TestHelpers.PollUntilAsync(async () => (await api.GetFromJsonAsync<CertificateRequest>($"/v1/certificate-requests/{id}", Ct))!,
            r => r.Status == CertificateRequestStatus.Issued, TimeSpan.FromSeconds(120), TimeSpan.FromSeconds(2));
        var pfx = await api.PostAsJsonAsync($"/v1/certificate-requests/{id}/pfx", new { password = "agent-test", includeChain = false }, Ct);
        using var leaf = X509CertificateLoader.LoadPkcs12(await pfx.Content.ReadAsByteArrayAsync(Ct), "agent-test");
        await using var endpoint = TestTlsEndpoint.Serving(leaf);
        await using var proxy = new SwitchableProxy();
        var config = WriteConfig(endpoint.Port, proxy.Port, "test-m2m-secret");

        async Task<int> ReportedAsync() => (await api.GetFromJsonAsync<JsonElement>($"/v1/certificate-requests/{id}/observations", Ct))
            .EnumerateArray().Count(o => o.GetProperty("reported").GetBoolean() && o.GetProperty("address").GetString() == "192.0.2.77");

        // Qertum cannot be reached: the report waits.
        proxy.Off = true;
        var (offline, offlineOutput) = await OnceAsync(config);
        Assert.Equal(1, offline);
        Assert.Contains("cannot be reached", offlineOutput);
        Assert.Equal(0, await ReportedAsync());

        // Back again: delivered, through the proxy.
        proxy.Off = false;
        var (online, onlineOutput) = await OnceAsync(config);
        Assert.True(online == 0, onlineOutput);
        Assert.Contains("Current", onlineOutput);
        Assert.Equal(1, await ReportedAsync());
        Assert.Contains(proxy.Requests, r => r.StartsWith("POST ", StringComparison.Ordinal) && r.Contains("/v1/deployment-reports"));

        // The credential no longer works: refused, and the report is kept.
        File.WriteAllText(Path.Combine(_folder, "secret"), "replaced-secret");
        var (revoked, revokedOutput) = await OnceAsync(config);
        Assert.Equal(1, revoked);
        Assert.Contains("refused the agent's client", revokedOutput);
    }

    /// <summary>A forward proxy for plain http requests: enough for the test stack, which runs on http loopback addresses.</summary>
    private sealed class SwitchableProxy : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _loop;

        public SwitchableProxy()
        {
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _loop = Task.Run(LoopAsync);
        }

        public int Port { get; }
        public volatile bool Off;
        public System.Collections.Concurrent.ConcurrentQueue<string> Requests { get; } = new();

        private async Task LoopAsync()
        {
            try
            {
                while (true)
                {
                    var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                    _ = Task.Run(() => ServeAsync(client));
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException) { }
        }

        // One request per connection: the head up to the blank line, then bytes both ways until either side closes.
        private async Task ServeAsync(TcpClient client)
        {
            using var _ = client;
            if (Off) return;
            try
            {
                var stream = client.GetStream();
                var head = new List<byte>();
                var one = new byte[1];
                while (!(head.Count > 3 && head[^1] == '\n' && head[^2] == '\r' && head[^3] == '\n') && await stream.ReadAsync(one, _stop.Token) > 0)
                    head.Add(one[0]);
                var text = Encoding.ASCII.GetString([.. head]);
                var parts = text[..text.IndexOf("\r\n", StringComparison.Ordinal)].Split(' ');
                Requests.Enqueue($"{parts[0]} {parts[1]}");
                var target = new Uri(parts[1]);
                var forwarded = $"{parts[0]} {target.PathAndQuery} HTTP/1.1\r\nConnection: close\r\n" + text[(text.IndexOf("\r\n", StringComparison.Ordinal) + 2)..];
                using var server = new TcpClient();
                await server.ConnectAsync(target.Host, target.Port, _stop.Token);
                var upstream = server.GetStream();
                await upstream.WriteAsync(Encoding.ASCII.GetBytes(forwarded), _stop.Token);
                var up = stream.CopyToAsync(upstream, _stop.Token);
                await upstream.CopyToAsync(stream, _stop.Token);
            }
            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException) { }
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            _listener.Stop();
            await _loop;
            _stop.Dispose();
        }
    }
}
