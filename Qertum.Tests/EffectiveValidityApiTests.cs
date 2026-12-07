using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Services;

namespace Qertum.Tests;

/// <summary>
/// The list and detail responses say how long a request not yet issued will be valid
/// (<c>effectiveValidityDays</c>): its own value, else the template default, else the CA default.
/// </summary>
public sealed class EffectiveValidityApiTests
{
    [Fact]
    public async Task ListAndDetail_CarryTheValidityARequestWillGet()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = ApiServiceTests.CreateFactory();
        await ApiServiceTests.EnsureDbAsync(factory, ct);

        CertificateRequest asked, templateDefault, caDefault, issued;
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
            var settings = await db.Settings.SingleAsync(ct);
            settings.CertificateValidityDays = 200;
            db.CertificateTemplates.AddRange(
                new CertificateTemplate { TypeKey = "ShortLived", Name = "Short lived", ValidityDays = 30 },
                new CertificateTemplate { TypeKey = "NoOwnValidity", Name = "No own validity", ValidityDays = null });
            asked = new CertificateRequest { CommonName = "asked.test", Type = "ShortLived", ValidityDays = 10 };
            templateDefault = new CertificateRequest { CommonName = "template.test", Type = "ShortLived" };
            caDefault = new CertificateRequest { CommonName = "ca.test", Type = "NoOwnValidity" };
            issued = new CertificateRequest
            {
                CommonName = "issued.test", Type = "ShortLived", Status = CertificateRequestStatus.Issued,
                ValidFrom = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc),
                ValidTo = new DateTime(2026, 1, 31, 0, 0, 0, DateTimeKind.Utc)
            };
            db.CertificateRequests.AddRange(asked, templateDefault, caDefault, issued);
            await db.SaveChangesAsync(ct);
        }

        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Test");

        async Task<int?> DetailAsync(CertificateRequest request)
        {
            using var doc = JsonDocument.Parse(await client.GetStringAsync($"/v1/certificate-requests/{request.Id}", ct));
            return EffectiveDays(doc.RootElement);
        }

        Assert.Equal(10, await DetailAsync(asked));
        Assert.Equal(30, await DetailAsync(templateDefault));
        Assert.Equal(200, await DetailAsync(caDefault));
        Assert.Null(await DetailAsync(issued));

        using var list = JsonDocument.Parse(await client.GetStringAsync("/v1/certificate-requests?pageSize=100", ct));
        var byName = list.RootElement.GetProperty("items").EnumerateArray()
            .ToDictionary(i => i.GetProperty("commonName").GetString()!, EffectiveDays);
        Assert.Equal(10, byName["asked.test"]);
        Assert.Equal(30, byName["template.test"]);
        Assert.Equal(200, byName["ca.test"]);
        Assert.Null(byName["issued.test"]);
    }

    [Fact]
    public async Task APendingRootCaRequest_CarriesTheValidityChosenAtOnboarding()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = ApiServiceTests.CreateFactory();
        await ApiServiceTests.EnsureDbAsync(factory, ct);

        CertificateRequest root;
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
            (await db.Settings.SingleAsync(ct)).CertificateValidityDays = 200;
            root = new CertificateRequest
            {
                CommonName = "Qertum Root", Type = WellKnownCertificateTypes.RootCa,
                PropertiesJson = JsonSerializer.Serialize(new RootCaProperties { ValidityDays = 7300 })
            };
            db.CertificateRequests.Add(root);
            await db.SaveChangesAsync(ct);
        }

        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Test");

        using var detail = JsonDocument.Parse(await client.GetStringAsync($"/v1/certificate-requests/{root.Id}", ct));
        Assert.Equal(7300, EffectiveDays(detail.RootElement));

        using var list = JsonDocument.Parse(await client.GetStringAsync("/v1/certificate-requests?pageSize=100", ct));
        var item = list.RootElement.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("commonName").GetString() == "Qertum Root");
        Assert.Equal(7300, EffectiveDays(item));
    }

    private static int? EffectiveDays(JsonElement request) =>
        request.TryGetProperty("effectiveValidityDays", out var value) && value.ValueKind == JsonValueKind.Number
            ? value.GetInt32()
            : null;
}
