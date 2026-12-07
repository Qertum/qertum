using Qertum.Services;

namespace Qertum.Web.Components.Pages;

/// <summary>
/// How long a certificate request asks to be valid, worded the same on the request list and the
/// request detail page. The API fills <see cref="CertificateRequest.EffectiveValidityDays"/> while a
/// request has no certificate; once issued, its validity dates say what it got.
/// </summary>
public static class RequestValidity
{
    /// <summary>
    /// "90 days (requested)" when the request asked for a validity (a root CA request always did, at
    /// onboarding), "365 days (default)" when it takes its template's or the CA's default, "3650 days (issued)"
    /// for an issued certificate that asked for none, null when nothing is known.
    /// </summary>
    public static string? Describe(CertificateRequest request)
    {
        if (request.ValidityDays is > 0 and var requested)
            return $"{Days(requested)} (requested)";
        if (request.EffectiveValidityDays is > 0 and var effective)
            return request.Type == WellKnownCertificateTypes.RootCa
                ? $"{Days(effective)} (requested)"
                : $"{Days(effective)} (default)";
        if (IssuedLength(request) is { } issued)
            return $"{issued} (issued)";
        return null;
    }

    /// <summary>Length of an issued certificate's validity in whole days, or null without both dates.</summary>
    public static string? IssuedLength(CertificateRequest request) =>
        request is { ValidFrom: { } from, ValidTo: { } to } && to > from
            ? Days((int)Math.Round((to - from).TotalDays))
            : null;

    private static string Days(int days) => days == 1 ? "1 day" : $"{days} days";
}
