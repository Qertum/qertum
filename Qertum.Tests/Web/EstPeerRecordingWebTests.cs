using Bunit;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Web.Components.Pages;

namespace Qertum.Tests.Web;

public sealed class EstPeerRecordingWebTests : IAsyncDisposable
{
    private readonly List<BunitContext> contexts = [];

    public async ValueTask DisposeAsync()
    {
        foreach (var c in contexts) await c.DisposeAsync();
    }

    private IRenderedComponent<Settings> RenderEst(BunitContext context)
    {
        contexts.Add(context);
        var cut = context.Render<Settings>();
        cut.WaitForAssertion(() => Assert.NotEmpty(cut.FindAll("#settings-tab-est")));
        cut.Find("#settings-tab-est").Click();
        return cut;
    }

    [Fact]
    public void ShowsTheStoredStateAndWhatIsRecorded()
    {
        var cut = RenderEst(SettingsPageHarness.NewContext(admin: true, recordEstPeerAddresses: false));
        Assert.NotNull(cut.Find("#est-peer-recording option[value='off']").GetAttribute("selected"));
        var help = cut.Find("[data-test='est-peer-recording-help']").TextContent;
        Assert.Contains("IP address", help);
        Assert.Contains("retention", help);
    }

    [Fact]
    public void ANonAdmin_SeesItReadOnly() =>
        Assert.NotNull(RenderEst(SettingsPageHarness.NewContext(admin: false)).Find("#est-peer-recording").GetAttribute("disabled"));

    [Fact]
    public void TurningItOff_CallsItsOwnEndpoint()
    {
        var context = SettingsPageHarness.NewContext(admin: true);
        var cut = RenderEst(context);
        cut.Find("#est-peer-recording").Change("off");
        cut.WaitForAssertion(() => Assert.Contains("EST peer recording is now off", cut.Markup));
        var put = context.Services.GetRequiredService<SettingsPageHarness.RequestLog>().Requests
            .Single(r => r.Path == "/v1/settings/est-peer-recording");
        Assert.Equal(HttpMethod.Put, put.Method);
        Assert.Contains("\"enabled\":false", put.Body);
    }
}
