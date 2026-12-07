using System.Text.Json;
using Qertum.Services;

namespace Qertum.Tests.Notifications;

public sealed class NotificationMessageRendererTests
{
    private static string Payload(string @event, string family, Guid? resourceId, string? resourceName,
        Dictionary<string, string?> data, string? detail = null) =>
        JsonSerializer.Serialize(new
        {
            @event, family, timestamp = new DateTime(2026, 11, 25, 9, 30, 0, DateTimeKind.Utc), performedBy = "alice",
            resourceId, resourceName, detail, data
        }, new JsonSerializerOptions(JsonSerializerDefaults.Web));

    [Fact]
    public void RendersTitleSummaryAndAllowlistedFields()
    {
        var payload = Payload("CertificateExpiring", "Notice", Guid.NewGuid(), "www.example.com",
            new() { ["daysLeft"] = "7", ["ownerTeam"] = "web", ["ticketReference"] = null, ["validTo"] = "2026-12-02T00:00:00Z" });

        var message = NotificationMessageRenderer.Render(payload, publicWebUrl: null);

        Assert.Equal("Certificate expiring", message.Title);
        Assert.Equal("Certificate expiring: www.example.com", message.Summary);
        Assert.Equal(
            [new("Days left", "7"), new("Owner team", "web"), new("Valid to", "2026-12-02T00:00:00Z")],
            message.Fields);
        Assert.Equal("alice", message.Actor);
        Assert.Equal(new DateTime(2026, 11, 25, 9, 30, 0, DateTimeKind.Utc), message.Timestamp);
        Assert.Null(message.Detail);
    }

    [Fact]
    public void KeyAccessMessageHasNoResourceNameOrLink()
    {
        var payload = Payload("PrivateKeyDownloaded", "KeyAccess", null, null, new() { ["publicKeyThumbprint"] = "ab12" });

        var message = NotificationMessageRenderer.Render(payload, "https://ca.example.com");

        Assert.Equal("Private key downloaded", message.Summary);
        Assert.Null(message.Link);
        Assert.Equal([new NotificationField("Public key thumbprint", "ab12")], message.Fields);
    }

    [Fact]
    public void NoLinkWithoutPublicWebUrl()
    {
        var payload = Payload("Issued", "CertificateRequest", Guid.NewGuid(), "www.example.com", []);

        Assert.Null(NotificationMessageRenderer.Render(payload, publicWebUrl: null).Link);
        Assert.Null(NotificationMessageRenderer.Render(payload, publicWebUrl: "").Link);
    }

    [Fact]
    public void LinkPointsAtTheCertificateRequest()
    {
        var id = Guid.NewGuid();
        var payload = Payload("CertificateExpiring", "Notice", id, "www.example.com", []);

        var message = NotificationMessageRenderer.Render(payload, "https://ca.example.com/");

        Assert.Equal($"https://ca.example.com/certificate-requests/{id}", message.Link);
    }

    [Fact]
    public void FamiliesWithoutAPageForTheirResourceGetNoLink()
    {
        var payload = Payload("TemplateDeleted", "Template", Guid.NewGuid(), "WebServer", []);

        Assert.Null(NotificationMessageRenderer.Render(payload, "https://ca.example.com").Link);
    }

    [Fact]
    public void DetailIsCarried()
    {
        var payload = Payload("Issued", "CertificateRequest", Guid.NewGuid(), "www.example.com", [], detail: "Test notification");

        Assert.Equal("Test notification", NotificationMessageRenderer.Render(payload, null).Detail);
    }

    [Fact]
    public void TheRendererAddsNoFieldThePayloadDoesNotHold()
    {
        var payload = Payload("Issued", "CertificateRequest", Guid.NewGuid(), "www.example.com", new() { ["ownerTeam"] = "web" });

        Assert.Equal([new NotificationField("Owner team", "web")], NotificationMessageRenderer.Render(payload, null).Fields);
    }
}
