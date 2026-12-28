using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Bunit;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Time.Testing;
using Qertum.Cli.Commands;
using Qertum.Services;
using Qertum.Services.Deployment;
using Qertum.Tests.BulkOperations;
using Qertum.Tests.Issuers;
using Qertum.Web.Components.Pages;

namespace Qertum.Tests.Deployment;

/// <summary>Agents as Qertum sees them: silent, recovered, with too much access, removed.</summary>
public sealed class DeploymentAgentTests
{
    private const string Foreign = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    private static CancellationToken Ct => Xunit.TestContext.Current.CancellationToken;

    private readonly RecordingAudit _audit = new();
    private readonly FakeTimeProvider _clock = new(DateTimeOffset.UtcNow);

    private async Task<IssuerApiHost> HostAsync()
    {
        var host = new IssuerApiHost(services =>
        {
            services.RemoveAll<IAuditLogService>();
            services.AddSingleton<IAuditLogService>(_audit);
            services.RemoveAll<TimeProvider>();
            services.AddSingleton<TimeProvider>(_clock);
        });
        await host.GrantAsync("agent", AppPermissions.DeploymentsReport);
        await host.GrantAsync("broad", AppPermissions.DeploymentsReport, AppPermissions.CertificatesView);
        await host.GrantAsync("operator", AppPermissions.SettingsEdit);
        return host;
    }

    private static async Task<JsonElement> ReportAsync(IssuerApiHost host, string subject, string role = "agent", int? interval = 60)
    {
        using var response = await host.Sub(subject, role).PostAsJsonAsync("/v1/deployment-reports",
            new { fingerprint = Foreign, name = "www.x.local", address = "192.0.2.10", port = 443, intervalMinutes = interval }, Ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
    }

    private static async Task<List<DeploymentAgentInfo>> ListAsync(IssuerApiHost host) =>
        (await host.Role("operator").GetFromJsonAsync<List<DeploymentAgentInfo>>("/v1/deployment-agents", Ct))!;

    private static async Task<AttentionItem?> AttentionAsync(IssuerApiHost host, AttentionKind kind) =>
        (await host.Role("operator").GetFromJsonAsync<AttentionReport>("/v1/dashboard/attention", Ct))!.Items.SingleOrDefault(i => i.Kind == kind);

    [Fact]
    public async Task ASilentAgent_IsShownOnTheDashboard_UntilItReportsAgain()
    {
        await using var host = await HostAsync();
        await ReportAsync(host, "agent-1");
        await ReportAsync(host, "agent-2", interval: 1440);
        _clock.Advance(TimeSpan.FromMinutes(130));
        Assert.Null(await AttentionAsync(host, AttentionKind.AgentSilent));

        _clock.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal(1, (await AttentionAsync(host, AttentionKind.AgentSilent))!.Count);
        var agents = await ListAsync(host);
        Assert.Equal([("agent-1", true), ("agent-2", false)], agents.Select(a => (a.Subject, a.Silent)));
        Assert.Equal((1, 0, 1), (agents[0].Targets, agents[0].RenewalAvailable, agents[0].Unknown));

        await ReportAsync(host, "agent-1");
        Assert.Null(await AttentionAsync(host, AttentionKind.AgentSilent));
        var recovered = (await ListAsync(host)).Single(a => a.Subject == "agent-1");
        Assert.True(recovered.FirstReportUtc < recovered.LastReportUtc);
    }

    [Fact]
    public async Task AReportWithoutAnInterval_IsNotAnAgent()
    {
        await using var host = await HostAsync();
        await ReportAsync(host, "script-1", interval: null);
        Assert.Empty(await ListAsync(host));
    }

    [Fact]
    public async Task TooMuchAccess_IsAWarning_ToldToTheAgent_AuditedOnce_AndGoneWhenFixed()
    {
        await using var host = await HostAsync();
        for (var i = 0; i < 3; i++)
        {
            var answer = await ReportAsync(host, "agent-1", "broad");
            Assert.Equal(["certificates.view"], answer.GetProperty("excessPermissions").EnumerateArray().Select(p => p.GetString()));
        }

        var entry = Assert.Single(_audit.Entries, e => e.Action == "AgentAccessTooBroad");
        Assert.Contains("certificates.view", entry.Detail);
        Assert.Equal(1, (await AttentionAsync(host, AttentionKind.AgentAccessTooBroad))!.Count);

        await ReportAsync(host, "agent-1");
        Assert.Null(await AttentionAsync(host, AttentionKind.AgentAccessTooBroad));
        await ReportAsync(host, "agent-1", "admin");
        Assert.Equal(AppPermissions.All.Count - 1, Assert.Single(await ListAsync(host)).ExcessPermissions.Count);
    }

    [Fact]
    public async Task TheFirstReportsOfAnAgent_ArrivingTogether_MakeOneRow()
    {
        await using var host = await HostAsync();
        await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => ReportAsync(host, "agent-1")));
        Assert.Single(await ListAsync(host));
        await using var db = host.Kit.Database.CreateContext();
        Assert.Equal(1, await db.DeploymentReports.CountAsync(Ct));
    }

    [Fact]
    public async Task Removing_DeletesTheReports_NeedsSettingsEdit_AndIsAudited()
    {
        await using var host = await HostAsync();
        await ReportAsync(host, "agent-1");
        var id = Assert.Single(await ListAsync(host)).Id;

        Assert.Equal(HttpStatusCode.Forbidden, (await host.Role("agent").DeleteAsync($"/v1/deployment-agents/{id}", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.Role("agent").GetAsync("/v1/deployment-agents", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await host.Role("operator").DeleteAsync($"/v1/deployment-agents/{id}", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await host.Role("operator").DeleteAsync($"/v1/deployment-agents/{id}", Ct)).StatusCode);

        Assert.Empty(await ListAsync(host));
        await using var db = host.Kit.Database.CreateContext();
        Assert.False(await db.DeploymentReports.AnyAsync(Ct));
        Assert.Single(_audit.Entries, e => e.Action == "DeploymentAgentRemoved");
    }

    private const string TwoAgents = """
        [{"id":"11111111-1111-1111-1111-111111111111","name":"dmz-1","subject":"s1","intervalMinutes":60,"firstReportUtc":"2026-12-01T00:00:00Z",
          "lastReportUtc":"2026-12-02T03:04:00Z","silent":true,"excessPermissions":["settings.edit"],"targets":3,"renewalAvailable":1,"unknown":0},
         {"id":"22222222-2222-2222-2222-222222222222","name":"dmz-2","subject":"s2","intervalMinutes":60,"firstReportUtc":"2026-12-01T00:00:00Z",
          "lastReportUtc":"2026-12-02T03:04:00Z","silent":false,"excessPermissions":[],"targets":2,"renewalAvailable":0,"unknown":0}]
        """;

    private sealed class Api : HttpMessageHandler
    {
        public List<string> Calls { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls.Add($"{request.Method} {request.RequestUri!.PathAndQuery}");
            return Task.FromResult(Answer(request.Method));
        }

        private static HttpResponseMessage Answer(HttpMethod method) => method == HttpMethod.Delete ? new(HttpStatusCode.NoContent)
            : new(HttpStatusCode.OK) { Content = new StringContent(TwoAgents, Encoding.UTF8, "application/json") };
    }

    private static CertificateRequestsApiClient Client(Api api) => new(new HttpClient(api) { BaseAddress = new Uri("http://api.test/") });

    [Fact]
    public async Task ThePage_ShowsStatusAndAccess_AndAsksBeforeRemoving()
    {
        await using var context = new BunitContext();
        context.JSInterop.Mode = JSRuntimeMode.Loose;
        var api = new Api();
        context.Services.AddSingleton(_ => Client(api));
        var page = context.Render<DeploymentAgentsPage>();

        var rows = page.WaitForElements("[data-test='agent-row']");
        Assert.Equal(["Silent", "Reporting"], rows.Select(r => r.QuerySelector(".badge")!.TextContent.Trim()));
        Assert.Contains("settings.edit", Assert.Single(page.FindAll("[data-test='agent-excess']")).TextContent);

        page.FindAll("[data-test='agent-remove']")[0].Click();
        Assert.DoesNotContain(api.Calls, c => c.StartsWith("DELETE", StringComparison.Ordinal));
        page.FindAll("button").Last(b => b.TextContent.Trim() == "Remove").Click();
        page.WaitForAssertion(() => Assert.Contains("DELETE /v1/deployment-agents/11111111-1111-1111-1111-111111111111", api.Calls));
    }

    [Fact]
    public async Task TheCommand_ListsTheSame()
    {
        using var output = new StringWriter();
        Assert.Equal(0, await AgentCommands.RunListAsync(Client(new Api()), false, output, Ct));
        Assert.Contains("silent", output.ToString());
        Assert.Contains("settings.edit", output.ToString());
    }
}
