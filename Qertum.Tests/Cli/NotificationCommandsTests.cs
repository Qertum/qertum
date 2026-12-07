using System.CommandLine;
using Qertum.Cli.Commands;
using Qertum.Services;

namespace Qertum.Tests.Cli;

public sealed class NotificationCommandsTests
{
    private static Command Notifications() => NotificationCommands.Build(
        new Option<string?>("--api-url"), new Option<string?>("--identity-url"),
        new Option<string?>("--token"), new Option<string>("--output"));

    private static Command Webhooks() => WebhookCommands.Build(
        new Option<string?>("--api-url"), new Option<string?>("--identity-url"),
        new Option<string?>("--token"), new Option<string>("--output"));

    private const string Sub = "3f2c9a1e-0000-0000-0000-000000000000";
    private const string Target = "7b1d0c2e-0000-0000-0000-000000000000";

    [Fact]
    public void ExposesSubscriptionsTargetsDeliveriesAndChannels()
    {
        var root = Notifications();
        Assert.Equal(["channels", "deliveries", "subscriptions", "targets"], root.Subcommands.Select(c => c.Name).Order(StringComparer.Ordinal));
        var targets = root.Subcommands.Single(c => c.Name == "targets");
        Assert.Equal(["add", "list", "remove", "update"], targets.Subcommands.Select(c => c.Name).Order(StringComparer.Ordinal));
        Assert.Equal(["email", "webhook"], targets.Subcommands.Single(c => c.Name == "add").Subcommands.Select(c => c.Name).Order(StringComparer.Ordinal));
        Assert.Equal(["email", "webhook"], targets.Subcommands.Single(c => c.Name == "update").Subcommands.Select(c => c.Name).Order(StringComparer.Ordinal));
    }

    [Theory]
    [InlineData("subscriptions create -n x -F Notice -e CertificateExpiring")]
    [InlineData($"targets add webhook {Sub} --url https://a.example.com/ --secret s")]
    [InlineData($"targets add email {Sub} --to a@example.com --to b@example.com --include-contact")]
    [InlineData($"targets update webhook {Sub} {Target} --secret \"\" --disable")]
    [InlineData($"targets update email {Sub} {Target} --to a@example.com --include-contact false")]
    [InlineData($"targets remove {Sub} {Target}")]
    [InlineData($"targets list {Sub}")]
    public void TheseCommandLinesParse(string line) => Assert.Empty(Notifications().Parse(line).Errors);

    [Theory]
    [InlineData("subscriptions create -n x --webhook https://a.example.com/")]
    [InlineData($"targets add webhook {Sub}")]
    [InlineData($"targets add email {Sub}")]
    [InlineData($"targets add slack {Sub} --url https://hooks.slack.com/x")]
    [InlineData($"targets update email {Sub} {Target} --include-contact maybe")]
    public void TheseCommandLinesAreRefused(string line) => Assert.NotEmpty(Notifications().Parse(line).Errors);

    private static NotificationSubscription Existing()
    {
        var id = new NotificationSubscriptionId(Guid.NewGuid());
        return new NotificationSubscription
        {
            Id = id, Name = "pki", Family = WebhookEventFamily.Notice, EventsJson = """["CertificateExpiring"]""", IsEnabled = true,
            Targets =
            [
                new WebhookTarget { Id = new NotificationTargetId(Guid.NewGuid()), SubscriptionId = id, Url = "https://a.example.com/", Secret = "kept" },
                new EmailTarget { Id = new NotificationTargetId(Guid.NewGuid()), SubscriptionId = id, Recipients = ["a@example.com"], IncludeCertificateContact = true }
            ]
        };
    }

    [Fact]
    public void ASubscriptionUpdateSendsNoTargets()
    {
        var existing = Existing();

        var request = NotificationCommands.BuildFieldsUpdate(existing, "renamed", existing.Family, null, false);

        Assert.Null(request.Targets);
        Assert.Equal(("renamed", """["CertificateExpiring"]""", false), (request.Name, request.EventsJson, request.IsEnabled));
    }

    [Fact]
    public void AWebhookUpdateKeepsWhatIsNotGivenAndTheSecret()
    {
        var existing = (WebhookTarget)Existing().Targets[0];

        var keep = NotificationTargetCommands.BuildWebhookUpdate(existing, null, null, null);
        var clear = NotificationTargetCommands.BuildWebhookUpdate(existing, "https://b.example.com/", "", false);

        Assert.Equal((existing.Id.Value, "https://a.example.com/", (string?)null, true), (keep.Id!.Value, keep.Url, keep.Secret, keep.IsEnabled));
        Assert.Equal(("https://b.example.com/", "", false), (clear.Url, clear.Secret, clear.IsEnabled));
    }

    [Fact]
    public void AnEmailUpdateReplacesRecipientsOnlyWhenGiven()
    {
        var existing = (EmailTarget)Existing().Targets[1];

        var keep = NotificationTargetCommands.BuildEmailUpdate(existing, null, null, null);
        var replace = NotificationTargetCommands.BuildEmailUpdate(existing, ["b@example.com", "c@example.com"], false, null);

        Assert.Equal(["a@example.com"], keep.Recipients);
        Assert.True(keep.IncludeCertificateContact);
        Assert.Equal(["b@example.com", "c@example.com"], replace.Recipients);
        Assert.False(replace.IncludeCertificateContact);
    }

    [Fact]
    public void ListLineNeverPrintsAddresses()
    {
        var line = NotificationCommands.DescribeTargets(Existing());

        Assert.Equal("webhook a.example.com, email 1 recipient", line);
    }

    [Fact]
    public void WebhooksHelpSaysDeprecated()
    {
        var webhooks = Webhooks();
        Assert.Contains("Deprecated", webhooks.Description);
        foreach (var leaf in webhooks.Subcommands.Where(c => c.Name != "destinations"))
            Assert.StartsWith("Deprecated: use 'qca notifications", leaf.Description);
    }
}
