using Qertum.Services;
using Qertum.Services.Validators;

namespace Qertum.Tests.Notifications;

public sealed class SaveNotificationSubscriptionRequestValidatorTests
{
    private static SaveNotificationSubscriptionRequestValidator Validator(bool emailAvailable = true) =>
        new([new WebhookNotificationChannel(), new NotificationSubscriptionServiceTests.FakeEmailChannel(emailAvailable)]);

    private static SaveNotificationSubscriptionRequest Request(WebhookEventFamily family, params SaveNotificationTargetRequest[] targets) =>
        new() { Name = "pki", Family = family, Targets = [.. targets] };

    private static SaveEmailTargetRequest Email(params string[] recipients) => new() { Recipients = [.. recipients] };

    [Fact]
    public void AWebhookAndAnEmailTargetAreValid()
    {
        var result = Validator().Validate(Request(WebhookEventFamily.Notice,
            new SaveWebhookTargetRequest { Url = "https://hooks.example.test/{commonName}" },
            new SaveEmailTargetRequest { Recipients = ["pki@example.test"], IncludeCertificateContact = true }));

        Assert.True(result.IsValid, string.Join("; ", result.Errors));
    }

    [Fact]
    public void FamilyChangeAwayFromNoticeIsRefusedWhileContactIsIncluded()
    {
        var result = Validator().Validate(Request(WebhookEventFamily.Issuer,
            new SaveEmailTargetRequest { Recipients = ["pki@example.test"], IncludeCertificateContact = true }));

        Assert.Contains(result.Errors, e => e.PropertyName == "Targets[0].IncludeCertificateContact");
    }

    [Fact]
    public void EmailTargetRefusedWhileEmailIsUnavailable()
    {
        var result = Validator(emailAvailable: false).Validate(Request(WebhookEventFamily.Issuer, Email("pki@example.test")));

        Assert.Contains(result.Errors, e => e.ErrorMessage == "Email notifications are not configured on this server.");
    }

    [Fact]
    public void ADisabledEmailTargetStillSavesWhileEmailIsUnavailable()
    {
        var result = Validator(emailAvailable: false).Validate(Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Url = "https://hooks.example.test/" },
            new SaveEmailTargetRequest { Id = Guid.NewGuid(), Recipients = ["pki@example.test"], IsEnabled = false }));

        Assert.True(result.IsValid, string.Join("; ", result.Errors));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(21)]
    public void RecipientCountMustBeOneToTwenty(int count)
    {
        var result = Validator().Validate(Request(WebhookEventFamily.Issuer,
            Email([.. Enumerable.Range(0, count).Select(i => $"r{i}@example.test")])));

        Assert.Contains(result.Errors, e => e.PropertyName.StartsWith("Targets[0].Recipients", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("not-an-address")]
    [InlineData("Name <a@b.c>")]
    [InlineData("a@b.c\r\nBcc: x@y.z")]
    public void ARecipientMustBeAPlainAddress(string recipient)
    {
        var result = Validator().Validate(Request(WebhookEventFamily.Issuer, Email(recipient)));

        Assert.False(result.IsValid);
    }

    [Fact]
    public void DuplicateRecipientsDifferingInCaseAreRefused()
    {
        var result = Validator().Validate(Request(WebhookEventFamily.Issuer, Email("pki@example.test", "PKI@Example.test")));

        Assert.False(result.IsValid);
    }

    [Fact]
    public void ASubscriptionWithoutTargetsIsValid()
    {
        Assert.True(Validator().Validate(Request(WebhookEventFamily.Issuer)).IsValid);
        Assert.True(Validator().Validate(new SaveNotificationSubscriptionRequest { Name = "pki", Targets = null }).IsValid);
    }

    [Fact]
    public void ATargetIdMayAppearOnlyOnce()
    {
        var id = Guid.NewGuid();
        var result = Validator().Validate(Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Id = id, Url = "https://a.example.test/" },
            new SaveWebhookTargetRequest { Id = id, Url = "https://b.example.test/" },
            new SaveWebhookTargetRequest { Url = "https://c.example.test/" },
            new SaveWebhookTargetRequest { Url = "https://d.example.test/" }));

        var error = Assert.Single(result.Errors);
        Assert.Equal("Targets", error.PropertyName);
    }

    [Fact]
    public void AtMostTenTargets()
    {
        var result = Validator().Validate(Request(WebhookEventFamily.Issuer,
            [.. Enumerable.Range(0, 11).Select(i => new SaveWebhookTargetRequest { Url = $"https://h{i}.example.test/" })]));

        Assert.Contains(result.Errors, e => e.PropertyName == "Targets");
    }

    [Fact]
    public void TheSingleTargetCheckAppliesTheSameRules()
    {
        var channels = new INotificationChannel[] { new WebhookNotificationChannel(), new NotificationSubscriptionServiceTests.FakeEmailChannel(false) };

        Assert.Empty(SaveNotificationSubscriptionRequestValidator.ValidateTarget(
            new SaveWebhookTargetRequest { Url = "https://h.example.test/" }, WebhookEventFamily.Issuer, channels, checkAvailability: true));
        Assert.Contains(SaveNotificationSubscriptionRequestValidator.ValidateTarget(
                new SaveEmailTargetRequest { Recipients = ["a@example.test"] }, WebhookEventFamily.Issuer, channels, checkAvailability: true),
            f => f.Message == "Email notifications are not configured on this server.");
        Assert.Contains(SaveNotificationSubscriptionRequestValidator.ValidateTarget(
                new SaveEmailTargetRequest { Recipients = ["a@example.test"], IncludeCertificateContact = true }, WebhookEventFamily.Issuer,
                channels, checkAvailability: false),
            f => f.Property == "IncludeCertificateContact");
    }

    [Fact]
    public void WebhookTargetKeepsTheWebhookUrlRules()
    {
        var result = Validator().Validate(Request(WebhookEventFamily.Issuer,
            new SaveWebhookTargetRequest { Url = "ftp://h.example.test/" },
            new SaveWebhookTargetRequest { Url = "https://h.example.test/{contactEmail}" }));

        Assert.Contains(result.Errors, e => e.PropertyName == "Targets[0].Url");
        Assert.Contains(result.Errors, e => e.PropertyName == "Targets[1].Url");
    }

    [Fact]
    public void EventsMustBelongToTheFamily()
    {
        var result = Validator().Validate(new SaveNotificationSubscriptionRequest
        {
            Name = "pki", Family = WebhookEventFamily.Issuer, EventsJson = """["Issued"]""",
            Targets = [new SaveWebhookTargetRequest { Url = "https://h.example.test/" }]
        });

        Assert.Contains(result.Errors, e => e.PropertyName == "EventsJson");
    }
}
