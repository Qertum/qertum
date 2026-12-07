using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Web.Components.Pages;

namespace Qertum.Tests.Web;

/// <summary>
/// Webhook destination rules moved from Settings to the Webhook tab of the Notifications page; the old Settings deep
/// link redirects there.
/// </summary>
public sealed class SettingsWebhookDestinationsTabTests
{
    [Fact]
    public async Task TheOldSettingsDeepLinkRedirectsToTheNotificationsWebhookTab()
    {
        await using var context = SettingsPageHarness.NewContext(admin: true);
        var nav = context.Services.GetRequiredService<NavigationManager>();
        nav.NavigateTo(nav.GetUriWithQueryParameter("section", "webhooks"));

        context.Render<Settings>();

        Assert.EndsWith("/notifications?tab=webhook", nav.Uri);
    }

    [Fact]
    public async Task SettingsHasNoWebhookDestinationsTab()
    {
        await using var context = SettingsPageHarness.NewContext(admin: true);
        var cut = context.Render<Settings>();

        cut.WaitForAssertion(() => Assert.NotEmpty(cut.FindAll("#settings-tab-system")));
        Assert.Empty(cut.FindAll("#settings-tab-webhooks"));
    }
}
