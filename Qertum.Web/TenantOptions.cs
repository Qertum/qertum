namespace Qertum.Web;

/// <summary>
/// The customer's tenant name and an optional link to their tenant dashboard, shown on the Qertum dashboard. Set by the
/// orchestrator through <c>QERTUM_TENANT_NAME</c> and <c>QERTUM_TENANT_NAME_LINK</c>; unset shows nothing.
/// </summary>
public sealed class TenantOptions
{
    /// <summary>Name of the configuration section.</summary>
    public const string SectionName = "Tenant";

    /// <summary>Longest accepted name, after trimming.</summary>
    public const int MaxNameLength = 100;

    /// <summary>Longest accepted link.</summary>
    public const int MaxLinkLength = 500;

    /// <summary>Display name of the tenant; empty shows nothing.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Absolute http(s) URL the name links to; ignored without a name.</summary>
    public string Link { get; set; } = string.Empty;

    /// <summary>The trimmed name, or null when none is set.</summary>
    public string? DisplayName => string.IsNullOrWhiteSpace(Name) ? null : Name.Trim();

    /// <summary>The link, only when there is a name to carry it.</summary>
    public string? DisplayLink => DisplayName is null || Link.Length == 0 ? null : Link;

    /// <summary>Why the options are unusable, or null when they are fine.</summary>
    public static string? Problem(TenantOptions options)
    {
        var name = options.Name.Trim();
        if (name.Length > MaxNameLength)
            return $"Tenant:Name (QERTUM_TENANT_NAME) must be at most {MaxNameLength} characters.";
        if (name.Any(char.IsControl))
            return "Tenant:Name (QERTUM_TENANT_NAME) must not contain control characters.";
        if (options.Link.Length > 0 &&
            (options.Link.Length > MaxLinkLength
             || !Uri.TryCreate(options.Link, UriKind.Absolute, out var uri)
             || uri.Scheme is not ("http" or "https")))
            return $"Tenant:Link (QERTUM_TENANT_NAME_LINK) must be empty or an absolute http(s) URL of at most {MaxLinkLength} characters.";
        return null;
    }
}
