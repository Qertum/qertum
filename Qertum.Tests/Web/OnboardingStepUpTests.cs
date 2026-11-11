using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Services;
using Qertum.Web.Auth;
using Qertum.Web.Components.Layout;

namespace Qertum.Tests.Web;

public sealed class OnboardingStepUpTests : IDisposable
{
    private readonly BunitContext _context = new();
    private readonly StepUpNotifier _notifier = new();

    public OnboardingStepUpTests()
    {
        _context.Services.AddSingleton<IStepUpNotifier>(_notifier);
        _context.Services.AddSingleton(TimeProvider.System);
        _context.Services.AddHttpContextAccessor();
        _context.Services.AddHttpClient();
        _context.Services.AddSingleton<OidcTokenClient>();
        _context.Services.AddScoped<CircuitTokenAccessor>();
    }

    [Fact]
    public async Task AnOnboardingChallenge_NavigatesToReauthenticationWithTheOriginalPage()
    {
        var nav = _context.Services.GetRequiredService<NavigationManager>();
        nav.NavigateTo("/onboarding");
        var layout = _context.Render<OnboardingLayout>();

        await layout.InvokeAsync(() => _notifier.Raise(new StepUpChallenge("mfa", 300)));

        layout.WaitForAssertion(() => Assert.EndsWith(
            "/auth/step-up?returnUrl=%2Fonboarding&acr_values=mfa&max_age=300", nav.Uri));
    }

    [Fact]
    public async Task AChallengeAfterReturning_DoesNotRestartReauthentication()
    {
        var nav = _context.Services.GetRequiredService<NavigationManager>();
        var returned = StepUpRedirect.WithMarker("/onboarding", TimeProvider.System.GetUtcNow());
        nav.NavigateTo(returned);
        var layout = _context.Render<OnboardingLayout>();

        await layout.InvokeAsync(() => _notifier.Raise(new StepUpChallenge("mfa", 300)));

        Assert.EndsWith(returned, nav.Uri);
    }

    [Fact]
    public async Task ADisposedLayout_UnsubscribesFromChallenges()
    {
        var nav = _context.Services.GetRequiredService<NavigationManager>();
        nav.NavigateTo("/onboarding");
        var layout = _context.Render<OnboardingLayout>();
        await _context.DisposeAsync();

        _notifier.Raise(new StepUpChallenge("mfa", 300));

        Assert.EndsWith("/onboarding", nav.Uri);
    }

    public void Dispose() => _context.Dispose();
}
