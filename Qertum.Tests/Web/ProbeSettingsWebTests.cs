using Bunit;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Web.Components.Pages;

namespace Qertum.Tests.Web;

public sealed class ProbeSettingsWebTests : IAsyncDisposable
{
    private readonly List<BunitContext> contexts = [];

    public async ValueTask DisposeAsync()
    {
        foreach (var c in contexts) await c.DisposeAsync();
    }

    private IRenderedComponent<Settings> RenderProbing(BunitContext context)
    {
        contexts.Add(context);
        var cut = context.Render<Settings>();
        cut.WaitForAssertion(() => Assert.NotEmpty(cut.FindAll("#settings-tab-probing")));
        cut.Find("#settings-tab-probing").Click();
        return cut;
    }

    [Fact]
    public void ProbingTab_ShowsTheStoredSettingsAndWhatItDoes()
    {
        var cut = RenderProbing(SettingsPageHarness.NewContext(admin: true, probeJson:
            """ "probeEnabled":true,"probeAllowedNetworksJson":"[\"10.0.0.0/8\",\"192.168.1.0/24\"]","probeAllowedNamesJson":"[\".corp.example\"]","probePortsJson":"[443,8443]" """));
        Assert.NotNull(cut.Find("#probe-enabled option[value='on']").GetAttribute("selected"));
        Assert.Equal("10.0.0.0/8\n192.168.1.0/24", cut.Find("#probe-networks").GetAttribute("value"));
        Assert.Equal(".corp.example", cut.Find("#probe-names").GetAttribute("value"));
        Assert.Equal("443, 8443", cut.Find("#probe-ports").GetAttribute("value"));
        var help = cut.Find("[data-test='probe-help']").TextContent;
        Assert.Contains("outbound", help);
        Assert.Contains("TLS", help);
    }

    [Fact]
    public void ProbingTab_AdminSavesThroughItsOwnEndpoint()
    {
        var context = SettingsPageHarness.NewContext(admin: true);
        var cut = RenderProbing(context);
        cut.Find("#probe-enabled").Change("on");
        cut.Find("#probe-networks").Change("10.0.0.0/8\n\n 172.16.0.0/12 ");
        cut.Find("#probe-names").Change("");
        cut.Find("#probe-ports").Change("443 8443");
        cut.Find("[data-test='probe-save']").Click();

        cut.WaitForAssertion(() => Assert.Contains("Endpoint probe settings saved", cut.Markup));
        var put = context.Services.GetRequiredService<SettingsPageHarness.RequestLog>().Requests
            .Single(r => r.Path == "/v1/settings/probe");
        Assert.Equal(HttpMethod.Put, put.Method);
        Assert.Contains("\"enabled\":true", put.Body);
        Assert.Contains("\"allowedNetworks\":[\"10.0.0.0/8\",\"172.16.0.0/12\"]", put.Body);
        Assert.Contains("\"allowedNames\":[]", put.Body);
        Assert.Contains("\"ports\":[443,8443]", put.Body);
    }

    [Fact]
    public void ProbingTab_APortThatIsNotANumber_IsRefusedBeforeSaving()
    {
        var context = SettingsPageHarness.NewContext(admin: true);
        var cut = RenderProbing(context);
        cut.Find("#probe-ports").Change("443, https");
        cut.Find("[data-test='probe-save']").Click();
        cut.WaitForAssertion(() => Assert.Contains("https", cut.Find("[data-test='probe-error']").TextContent));
        Assert.DoesNotContain(context.Services.GetRequiredService<SettingsPageHarness.RequestLog>().Requests, r => r.Path == "/v1/settings/probe");
    }

    [Fact]
    public void ProbingTab_ReadOnlyForOthers()
    {
        var cut = RenderProbing(SettingsPageHarness.NewContext(admin: false));
        Assert.NotNull(cut.Find("#probe-enabled").GetAttribute("disabled"));
        Assert.NotNull(cut.Find("#probe-networks").GetAttribute("disabled"));
        Assert.Empty(cut.FindAll("[data-test='probe-save']"));
        Assert.Contains("Only an administrator", cut.Markup);
    }

    [Fact]
    public void GeneralSave_NeverSendsAChangedProbeSetting()
    {
        // The general Save posts the whole settings object; the server ignores the probe fields, and the page never edits them there.
        var context = SettingsPageHarness.NewContext(admin: true);
        var cut = RenderProbing(context);
        cut.Find("#probe-enabled").Change("on");
        Assert.DoesNotContain(context.Services.GetRequiredService<SettingsPageHarness.RequestLog>().Requests,
            r => r.Method == HttpMethod.Put && r.Path == "/v1/settings");
    }
}
