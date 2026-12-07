using Microsoft.Extensions.Options;
using Qertum.Services;

namespace Qertum.Tests.Notifications;

public sealed class EmailNotificationChannelTests
{
    private static EmailNotificationChannel Channel(string host = "smtp.example.com", SmtpSecurity security = SmtpSecurity.StartTls) =>
        new(Options.Create(new SmtpOptions { Host = host, FromAddress = "qertum@example.com", Security = security }));

    private static EmailTarget Target(bool includeContact, params string[] recipients) =>
        new() { Recipients = [.. recipients], IncludeCertificateContact = includeContact };

    private static Dictionary<string, string?> Contact(string? contact) => new() { ["contactEmail"] = contact };

    [Theory]
    [InlineData(true, "owner@example.com", new[] { "pki@example.com", "owner@example.com" })]
    [InlineData(false, "owner@example.com", new[] { "pki@example.com" })]
    [InlineData(true, "not an address", new[] { "pki@example.com" })]
    [InlineData(true, "Owner <owner@example.com>", new[] { "pki@example.com" })]
    [InlineData(true, null, new[] { "pki@example.com" })]
    public void ContactIsAddedOnlyWhenIncludedAndValid(bool include, string? contact, string[] expected)
    {
        var resolved = Channel().Resolve(Target(include, "pki@example.com"), Contact(contact));

        Assert.Equal(expected, resolved.Recipients);
        Assert.Null(resolved.Url);
    }

    [Fact]
    public void DuplicateContactIsNotAddedTwice()
    {
        var resolved = Channel().Resolve(Target(true, "owner@example.com"), Contact("OWNER@example.com"));

        Assert.Equal(["owner@example.com"], resolved.Recipients);
    }

    [Fact]
    public void UnavailableWithoutHost()
    {
        var status = Channel(host: "").GetStatus();

        Assert.False(status.Available);
        Assert.Equal("Email notifications are not configured on this server.", status.Reason);
    }

    [Fact]
    public void AvailableWithHostAndFlagsPlainSmtp()
    {
        Assert.Equal(new NotificationChannelStatus(NotificationChannelKind.Email, true, null, false), Channel().GetStatus());
        Assert.True(Channel(security: SmtpSecurity.None).GetStatus().PlainText);
    }
}
