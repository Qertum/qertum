using System.Text.Json.Serialization;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Services.Validators;

namespace Qertum.Services;

/// <summary>How the SMTP connection is secured.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<SmtpSecurity>))]
public enum SmtpSecurity
{
    /// <summary>Plain connection upgraded with STARTTLS, which is required (usually port 587).</summary>
    StartTls,

    /// <summary>TLS from the first byte (usually port 465).</summary>
    Implicit,

    /// <summary>No TLS: messages and credentials cross the network in clear text. Only for a relay on the same host or network.</summary>
    None
}

/// <summary>
/// The <c>Notifications:Email:Smtp</c> section: the SMTP server email notifications go through. Set by the operator in
/// configuration (environment variables <c>Notifications__Email__Smtp__Host</c> and so on), never at run time; the
/// password belongs in the environment, never in a committed file. An empty <see cref="Host"/> turns the email channel
/// off. Read by the ApiService (is the channel available) and the QueueConsumer (sending).
/// </summary>
public sealed class SmtpOptions
{
    public const string SectionName = "Notifications:Email:Smtp";

    /// <summary>SMTP server name or address; empty: email notifications are off.</summary>
    public string Host { get; set; } = string.Empty;

    /// <summary>SMTP port, 1 to 65535.</summary>
    public int Port { get; set; } = 587;

    /// <summary>Connection security.</summary>
    public SmtpSecurity Security { get; set; } = SmtpSecurity.StartTls;

    /// <summary>User name for SMTP authentication; empty: no authentication.</summary>
    public string Username { get; set; } = string.Empty;

    /// <summary>Password for SMTP authentication.</summary>
    public string Password { get; set; } = string.Empty;

    /// <summary>Sender address; required (a plain address) when <see cref="Host"/> is set.</summary>
    public string FromAddress { get; set; } = string.Empty;

    /// <summary>Sender display name.</summary>
    public string FromName { get; set; } = "Qertum";

    /// <summary>Connection and command timeout, 1 to 300 seconds.</summary>
    public int TimeoutSeconds { get; set; } = 30;

    /// <summary>Whether email notifications can be sent.</summary>
    public bool IsConfigured => Host.Length > 0;
}

/// <summary>Registers <see cref="SmtpOptions"/>.</summary>
public static class SmtpOptionsServiceCollectionExtensions
{
    /// <summary>Binds and validates <see cref="SmtpOptions"/>; an invalid value stops the host at startup.</summary>
    public static IServiceCollection AddSmtpOptions(this IServiceCollection services)
    {
        services.AddOptions<SmtpOptions>()
            .BindConfiguration(SmtpOptions.SectionName)
            .Validate(o => o.Port is >= 1 and <= 65535, "Notifications:Email:Smtp:Port must be between 1 and 65535.")
            .Validate(o => o.TimeoutSeconds is >= 1 and <= 300, "Notifications:Email:Smtp:TimeoutSeconds must be between 1 and 300.")
            .Validate(o => Enum.IsDefined(o.Security), "Notifications:Email:Smtp:Security must be StartTls, Implicit or None.")
            .Validate(o => !o.IsConfigured || SaveNotificationSubscriptionRequestValidator.IsPlainAddress(o.FromAddress),
                "Notifications:Email:Smtp:FromAddress must be a plain email address when Host is set.")
            .ValidateOnStart();
        return services;
    }
}
