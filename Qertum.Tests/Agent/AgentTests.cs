using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Time.Testing;
using Qertum.Cli.Agent;
using Qertum.Cli.Commands;
using Qertum.Services;
using Qertum.Services.Deployment.Probe;
using Qertum.Tests.Deployment;

namespace Qertum.Tests.Agent;

/// <summary><c>qca agent</c> on its own: configuration, checks, queue, delivery and status.</summary>
public sealed class AgentTests : IDisposable
{
    private const string Secret = "agent-secret-value";
    private readonly string _folder = Directory.CreateTempSubdirectory("qca-agent-").FullName;
    private readonly FakeTimeProvider _clock = new(DateTimeOffset.UtcNow);
    private readonly StringWriter _log = new();
    private readonly FakeQertum _qertum = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    /// <summary>Identity provider and API in one handler; records every call.</summary>
    private sealed class FakeQertum : HttpMessageHandler
    {
        public List<string> Calls { get; } = [];
        public List<JsonElement> Reports { get; } = [];
        public bool Offline { get; set; }
        public HttpStatusCode TokenStatus { get; set; } = HttpStatusCode.OK;
        public Queue<HttpStatusCode> ReportStatus { get; } = new();
        public string State { get; set; } = "Current";
        public string Excess { get; set; } = "";
        public string TokenEndpoint { get; set; } = "https://idp.test/connect/token";
        public string LastForm { get; private set; } = "";

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (Offline) throw new HttpRequestException("no route to host");
            Calls.Add($"{request.Method} {request.RequestUri}");
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
            switch (request.RequestUri!.AbsolutePath)
            {
                case "/.well-known/openid-configuration":
                    return Json(HttpStatusCode.OK, $$"""{"token_endpoint":"{{TokenEndpoint}}"}""");
                case "/connect/token":
                    LastForm = body;
                    return Json(TokenStatus, """{"access_token":"a.b.c","expires_in":600,"token_type":"Bearer"}""");
                default:
                    var status = ReportStatus.Count > 0 ? ReportStatus.Dequeue() : HttpStatusCode.OK;
                    if (status == HttpStatusCode.OK) Reports.Add(JsonDocument.Parse(body).RootElement.Clone());
                    return Json(status, status == HttpStatusCode.OK ? $$"""{"state":"{{State}}"{{Excess}}}""" : "{}");
            }
        }

        private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
            new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }

    private string WriteCertificate(string name, string file, bool der = false)
    {
        var pem = ProbeEligibilityTests.Pem(name, b => b.AddDnsName(name));
        var path = Path.Combine(_folder, file);
        if (der) File.WriteAllBytes(path, X509Certificate2.CreateFromPem(pem).RawData);
        else File.WriteAllText(path, "Subject: a comment line before the certificate\n" + pem);
        return CertificateMatchData.Sha256Hex(X509Certificate2.CreateFromPem(pem).RawData);
    }

    private string WriteConfig(string targets, string extra = "")
    {
        File.WriteAllText(Path.Combine(_folder, "secret"), Secret + "\n");
        var path = Path.Combine(_folder, "agent.json");
        File.WriteAllText(path, $$"""
            {
              // comments are allowed
              "apiUrl": "https://api.test", "identityUrl": "https://idp.test", "clientId": "agent-1", "clientSecretFile": "secret",
              "stateDirectory": "state", {{extra}}
              "targets": [ {{targets}} ]
            }
            """);
        return path;
    }

    private const string FileTarget = """{ "file": "a.pem", "name": "a.agent.local", "address": "192.0.2.1" }""";

    private (AgentRunner Runner, AgentReporter Reporter) Runner(string configPath)
    {
        var config = AgentConfig.Load(configPath);
        var store = new AgentStateStore(config.StateDirectory!);
        store.TryLock()!.Dispose();
        var reporter = new AgentReporter(config, _clock, _qertum);
        var runner = new AgentRunner(config, store, reporter, _clock, _log);
        runner.Resume();
        return (runner, reporter);
    }

    [Fact]
    public async Task Once_ReportsFilesAndEndpoints_AndCallsOnlyDiscoveryTokenAndReporting()
    {
        var pem = WriteCertificate("a.agent.local", "a.pem");
        var der = WriteCertificate("b.agent.local", "b.cer", der: true);
        var (_, intermediate, leaf) = TestTlsEndpoint.Chain("c.agent.local");
        await using var endpoint = TestTlsEndpoint.Serving(leaf, [intermediate]);
        var config = WriteConfig($$"""
            {{FileTarget}}, { "file": "b.cer", "name": "b.agent.local", "address": "192.0.2.1" },
            { "endpoint": "127.0.0.1:{{endpoint.Port}}", "name": "c.agent.local", "address": "192.0.2.3" }
            """);

        using var output = new StringWriter();
        Assert.Equal(0, await AgentCommands.RunAsync(config, once: true, output, TextWriter.Null, Ct, _qertum));

        Assert.Equal([pem, der, CertificateMatchData.Sha256Hex(leaf.RawData)], _qertum.Reports.Select(r => r.GetProperty("fingerprint").GetString()));
        var served = _qertum.Reports[2];
        Assert.Equal(("c.agent.local", "192.0.2.3", endpoint.Port), (served.GetProperty("name").GetString(), served.GetProperty("address").GetString(), served.GetProperty("port").GetInt32()));
        Assert.Equal(["c.agent.local"], served.GetProperty("certificateNames").EnumerateArray().Select(n => n.GetString()));
        Assert.Contains("c.agent.local", endpoint.SniSeen);
        Assert.Equal(["GET https://idp.test/.well-known/openid-configuration", "POST https://idp.test/connect/token", "POST https://api.test/v1/deployment-reports"],
            _qertum.Calls.Distinct());
        Assert.Contains($"client_secret={Secret}", _qertum.LastForm);
        Assert.DoesNotContain(Secret, output.ToString() + File.ReadAllText(Path.Combine(_folder, "state", "state.json")));
    }

    [Theory]
    [InlineData("-----BEGIN PRIVATE KEY-----\nMC4C\n-----END PRIVATE KEY-----\n{pem}")]
    [InlineData("-----BEGIN RSA PRIVATE KEY-----\nMC4C\n-----END RSA PRIVATE KEY-----\n{pem}")]
    [InlineData("no certificate here")]
    [InlineData("-----BEGIN CERTIFICATE-----\nAAAA")]
    public void AFileWithAPrivateKeyFirst_OrWithoutACertificate_IsRefused(string content)
    {
        var path = Path.Combine(_folder, "x.pem");
        File.WriteAllText(path, content.Replace("{pem}", ProbeEligibilityTests.Pem("x", b => b.AddDnsName("x"))));
        Assert.Throws<AgentCheckException>(() => AgentChecks.ReadFile(path));
    }

    [Fact]
    public void APkcs12File_IsRefused()
    {
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        using var leaf = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=x", key, System.Security.Cryptography.HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
        var path = Path.Combine(_folder, "x.pfx");
        File.WriteAllBytes(path, leaf.Export(X509ContentType.Pkcs12, "pw"));
        Assert.Throws<AgentCheckException>(() => AgentChecks.ReadFile(path));
    }

    [Fact]
    public async Task WhileQertumIsAway_ReportsWait_WithoutRepeats_AndSurviveARestart()
    {
        var first = WriteCertificate("a.agent.local", "a.pem");
        var config = WriteConfig(FileTarget);
        _qertum.Offline = true;
        var (runner, reporter) = Runner(config);
        using (reporter)
        {
            await runner.CheckAsync(Ct);
            Assert.False(await runner.DeliverAsync(Ct));
            _clock.Advance(TimeSpan.FromHours(1));
            await runner.CheckAsync(Ct);
            var second = WriteCertificate("a.agent.local", "a.pem");
            _clock.Advance(TimeSpan.FromHours(1));
            await runner.CheckAsync(Ct);
            Assert.Equal([first, second], runner.State.Queue.Select(s => s.Fingerprint));
        }

        _qertum.Offline = false;
        var (resumed, reporter2) = Runner(config);
        using (reporter2)
        {
            Assert.True(await resumed.DeliverAsync(Ct));
            Assert.Equal(2, _qertum.Reports.Count);
            // The first one is dated when it was seen, not when it was delivered.
            Assert.Equal(_clock.GetUtcNow().UtcDateTime.AddHours(-1), _qertum.Reports[0].GetProperty("seenAtUtc").GetDateTime(), TimeSpan.FromSeconds(1));
        }

        var (again, reporter3) = Runner(config);
        using (reporter3) Assert.True(await again.DeliverAsync(Ct));
        Assert.Equal(2, _qertum.Reports.Count);
    }

    [Fact]
    public async Task AStopHalfway_DoesNotSendADeliveredReportAgain()
    {
        WriteCertificate("a.agent.local", "a.pem");
        WriteCertificate("b.agent.local", "b.pem");
        var config = WriteConfig(FileTarget + """, { "file": "b.pem", "name": "b.agent.local", "address": "192.0.2.1" }""");
        _qertum.ReportStatus.Enqueue(HttpStatusCode.OK);
        _qertum.ReportStatus.Enqueue(HttpStatusCode.ServiceUnavailable);
        var (runner, reporter) = Runner(config);
        using (reporter)
        {
            await runner.CheckAsync(Ct);
            Assert.False(await runner.DeliverAsync(Ct));
        }

        var (resumed, reporter2) = Runner(config);
        using (reporter2) Assert.True(await resumed.DeliverAsync(Ct));

        Assert.Equal(["a.agent.local", "b.agent.local"], _qertum.Reports.Select(r => r.GetProperty("name").GetString()));
    }

    [Fact]
    public async Task ARefusedReport_IsDropped_AndTheRestIsDelivered_ButARevokedClientKeepsTheQueue()
    {
        WriteCertificate("a.agent.local", "a.pem");
        WriteCertificate("b.agent.local", "b.pem");
        var config = WriteConfig(FileTarget + """, { "file": "b.pem", "name": "b.agent.local", "address": "192.0.2.1" }""");
        var (runner, reporter) = Runner(config);
        using var _ = reporter;
        _qertum.TokenStatus = HttpStatusCode.Unauthorized;
        await runner.CheckAsync(Ct);
        Assert.False(await runner.DeliverAsync(Ct));
        Assert.Equal(2, runner.State.Queue.Count);
        Assert.Contains("refused the agent's client (401)", runner.State.DeliveryError);
        Assert.DoesNotContain(Secret, _log.ToString());

        _qertum.TokenStatus = HttpStatusCode.OK;
        _qertum.ReportStatus.Enqueue(HttpStatusCode.Forbidden);
        Assert.False(await runner.DeliverAsync(Ct));
        Assert.Contains("deployments.report", runner.State.DeliveryError);

        _qertum.ReportStatus.Enqueue(HttpStatusCode.BadRequest);
        Assert.True(await runner.DeliverAsync(Ct));
        Assert.Equal("b.agent.local", Assert.Single(_qertum.Reports).GetProperty("name").GetString());
        Assert.Null(runner.State.DeliveryError);
    }

    [Fact]
    public async Task AnExpiredToken_IsReplacedOnce_AndTheSecretNeverGoesToAPlainHttpAddress()
    {
        WriteCertificate("a.agent.local", "a.pem");
        var (runner, reporter) = Runner(WriteConfig(FileTarget));
        using var _ = reporter;
        _qertum.TokenEndpoint = "http://idp.test/connect/token";
        await runner.CheckAsync(Ct);
        Assert.False(await runner.DeliverAsync(Ct));
        Assert.DoesNotContain(_qertum.Calls, c => c.Contains("/connect/token"));

        _qertum.TokenEndpoint = "https://idp.test/connect/token";
        _qertum.ReportStatus.Enqueue(HttpStatusCode.Unauthorized);
        Assert.True(await runner.DeliverAsync(Ct));
        Assert.Equal(2, _qertum.Calls.Count(c => c.EndsWith("/connect/token")));
    }

    [Fact]
    public async Task ACredentialWithMoreAccess_IsWarnedAboutOncePerSignIn_AndOnlyARunningAgentSendsItsInterval()
    {
        WriteCertificate("a.agent.local", "a.pem");
        WriteCertificate("b.agent.local", "b.pem");
        var config = AgentConfig.Load(WriteConfig(FileTarget + """, { "file": "b.pem", "name": "b.agent.local", "address": "192.0.2.1" }"""));
        var store = new AgentStateStore(config.StateDirectory!);
        store.TryLock()!.Dispose();
        using var reporter = new AgentReporter(config, _clock, _qertum, running: true);
        var runner = new AgentRunner(config, store, reporter, _clock, _log);
        _qertum.Excess = ""","excessPermissions":["certificates.view","settings.edit"]""";

        await runner.CheckAsync(Ct);
        Assert.True(await runner.DeliverAsync(Ct));
        Assert.Equal(1, Warnings());
        Assert.Contains("(certificates.view, settings.edit)", _log.ToString());
        Assert.All(_qertum.Reports, r => Assert.Equal(60, r.GetProperty("intervalMinutes").GetInt32()));

        _clock.Advance(TimeSpan.FromHours(1));   // the token has expired: a new sign-in warns again
        await runner.CheckAsync(Ct);
        Assert.True(await runner.DeliverAsync(Ct));
        Assert.Equal(2, Warnings());

        _qertum.Reports.Clear();
        File.Delete(Path.Combine(_folder, "state", "state.json"));
        await AgentCommands.RunAsync(Path.Combine(_folder, "agent.json"), true, TextWriter.Null, TextWriter.Null, Ct, _qertum);
        Assert.All(_qertum.Reports, r => Assert.False(r.TryGetProperty("intervalMinutes", out var i) && i.ValueKind == JsonValueKind.Number));

        int Warnings() => _log.ToString().Split("more than deployments.report").Length - 1;
    }

    [Fact]
    public void TheDefaultConfiguration_IsInTheMachineFolder() =>
        Assert.Equal(OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Qertum", "agent.json")
            : "/etc/qertum/agent.json", AgentConfig.DefaultPath);

    [Fact]
    public void RealCalls_DoNotFollowRedirects_AndUseTheConfiguredProxy()
    {
        WriteCertificate("a.agent.local", "a.pem");
        using var handler = AgentReporter.CreateHandler(AgentConfig.Load(WriteConfig(FileTarget, "\"proxy\": \"http://proxy.test:3128\",")));
        Assert.False(handler.AllowAutoRedirect);
        Assert.Equal(new Uri("http://proxy.test:3128"), handler.Proxy!.GetProxy(new Uri("https://api.test")));
    }

    [Fact]
    public async Task Status_IsHealthyOnlyWhileChecksRunAndEverythingIsCurrent()
    {
        WriteCertificate("a.agent.local", "a.pem");
        var config = WriteConfig(FileTarget);
        Assert.Equal(1, AgentCommands.Status(config, false, TextWriter.Null, TextWriter.Null));
        Assert.Equal(0, await AgentCommands.RunAsync(config, true, TextWriter.Null, TextWriter.Null, Ct, _qertum));
        using var json = new StringWriter();
        Assert.Equal(0, AgentCommands.Status(config, true, json, TextWriter.Null));
        Assert.True(JsonDocument.Parse(json.ToString()).RootElement.GetProperty("healthy").GetBoolean());

        _qertum.State = "RenewalAvailable";
        await AgentCommands.RunAsync(config, true, TextWriter.Null, TextWriter.Null, Ct, _qertum);
        using var text = new StringWriter();
        Assert.Equal(1, AgentCommands.Status(config, false, text, TextWriter.Null));
        Assert.Contains("a newer certificate has been issued", text.ToString());

        var state = new AgentStateStore(Path.Combine(_folder, "state")).Load();
        Assert.False(AgentStatus.From(state, 60, DateTime.UtcNow.AddHours(3)).Healthy);
    }

    [Fact]
    public async Task ASecondAgent_AndADamagedStateFile_AreHandled()
    {
        WriteCertificate("a.agent.local", "a.pem");
        var config = WriteConfig(FileTarget);
        using var error = new StringWriter();
        using (new AgentStateStore(Path.Combine(_folder, "state")).TryLock())
            Assert.Equal(1, await AgentCommands.RunAsync(config, true, TextWriter.Null, error, Ct, _qertum));
        Assert.Contains("another agent", error.ToString());

        File.WriteAllText(Path.Combine(_folder, "state", "state.json"), "{");
        using var output = new StringWriter();
        Assert.Equal(0, await AgentCommands.RunAsync(config, true, output, TextWriter.Null, Ct, _qertum));
        Assert.Contains("state file is damaged", output.ToString());
        if (!OperatingSystem.IsWindows())
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(_folder, "state", "state.json")));
    }

    [Fact]
    public async Task TheLongRun_ChecksEachInterval_AndStopsWhenAsked()
    {
        WriteCertificate("a.agent.local", "a.pem");
        var (runner, reporter) = Runner(WriteConfig(FileTarget));
        using var _ = reporter;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var run = runner.RunAsync(stop.Token);
        for (var round = 1; round <= 3; round++)
        {
            await WaitAsync(() => _qertum.Reports.Count == round);
            await Task.Delay(50, Ct);   // the loop reaches its wait
            _clock.Advance(TimeSpan.FromMinutes(61));
        }
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);
    }

    private static async Task WaitAsync(Func<bool> condition)
    {
        for (var i = 0; i < 200 && !condition(); i++) await Task.Delay(25, Ct);
        Assert.True(condition());
    }

    [Fact]
    public void TheQueue_IsBounded_AndDropsWhatTheServerWouldRefuse()
    {
        var now = DateTime.UtcNow;
        var state = new AgentState();
        for (var i = 0; i < AgentState.MaxQueue + 10; i++) state.Enqueue(new Sighting("t", $"f{i}", [], "n", "192.0.2.1", 443, now));
        Assert.Equal((AgentState.MaxQueue, 10, "f10"), (state.Queue.Count, state.Discarded, state.Queue[0].Fingerprint));
        state.Enqueue(new Sighting("t", "new", [], "n", "192.0.2.1", 443, now.AddDays(30)));
        Assert.Equal("new", Assert.Single(state.Queue).Fingerprint);
    }

    [Fact]
    public void RetryDelay_Doubles_UpToTheInterval()
    {
        var hour = TimeSpan.FromHours(1);
        Assert.InRange(AgentRunner.RetryDelay(1, hour).TotalMinutes, 1, 1.2);
        Assert.InRange(AgentRunner.RetryDelay(4, hour).TotalMinutes, 8, 9.6);
        Assert.InRange(AgentRunner.RetryDelay(500, hour).TotalMinutes, 60, 72);
    }

    [Theory]
    [InlineData("\"apiUrl\": \"http://api.test\"", "apiUrl must be an https address")]
    [InlineData("\"identityUrl\": \"http://idp.test\"", "identityUrl must be an https address")]
    [InlineData("\"intervalMinutes\": 1", "intervalMinutes must be 5 to 1440")]
    [InlineData("\"proxy\": \"proxy\"", "proxy must be")]
    [InlineData("\"targets\": []", "targets must list")]
    [InlineData("\"targets\": [{\"name\":\"a\"}]", "exactly one of endpoint, file and store")]
    [InlineData("\"targets\": [{\"endpoint\":\"host\"}]", "must be host:port")]
    [InlineData("\"targets\": [{\"endpoint\":\"host:443/path\"}]", "must be host:port")]
    [InlineData("\"targets\": [{\"file\":\"a.pem\"}]", "name is missing")]
    [InlineData("\"targets\": [{\"endpoint\":\"h:443\",\"name\":\"*.a\"}]", "without wildcards")]
    [InlineData("\"targets\": [{\"file\":\"a\",\"name\":\"n\"},{\"file\":\"b\",\"name\":\"N\"}]", "two file or store targets")]
    [InlineData("\"tagets\": []", "tagets")]
    public void AWrongConfiguration_SaysWhatIsWrong(string change, string expected)
    {
        var path = Path.Combine(_folder, "bad.json");
        // The later key wins, so the change replaces the good value.
        File.WriteAllText(path, $$"""
            { "apiUrl": "https://api.test", "identityUrl": "https://idp.test", "clientId": "a", "clientSecretFile": "s",
              "targets": [{"endpoint":"h:443"}], {{change}} }
            """);
        Assert.Contains(expected, Assert.Throws<AgentConfigException>(() => AgentConfig.Load(path)).Message);
    }

    [Theory]
    [InlineData("host:443", "host", 443)]
    [InlineData("[2001:db8::1]:8443", "2001:db8::1", 8443)]
    [InlineData("192.0.2.1:25", "192.0.2.1", 25)]
    public void Endpoints_AreHostAndPort(string text, string host, int port)
    {
        Assert.True(new AgentTarget { Endpoint = text }.TryGetEndpoint(out var h, out var p));
        Assert.Equal((host, port), (h, p));
    }
}
