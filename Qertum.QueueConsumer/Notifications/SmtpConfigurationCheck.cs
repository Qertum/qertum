using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Qertum.Services;

namespace Qertum.QueueConsumer;

/// <summary>
/// Warns once at start about email settings an operator should know about: plain SMTP, and email targets that exist
/// while no SMTP host is configured (their deliveries fail at once). Never stops the host.
/// </summary>
internal sealed class SmtpConfigurationCheck(
    IOptions<SmtpOptions> smtp,
    IServiceScopeFactory scopeFactory,
    ILogger<SmtpConfigurationCheck> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        var options = smtp.Value;
        if (options.IsConfigured && options.Security == SmtpSecurity.None)
            logger.LogWarning("SMTP to {Host}:{Port} is not encrypted (Notifications:Email:Smtp:Security = None): " +
                "notification mail and SMTP credentials cross the network in clear text.", options.Host, options.Port);
        if (options.IsConfigured) return;

        try
        {
            await using var scope = scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
            var waiting = await db.NotificationTargets.CountAsync(t => t.Channel == NotificationChannelKind.Email && t.IsEnabled, cancellationToken);
            if (waiting > 0)
                logger.LogWarning("{Count} enabled email notification target(s) exist but no SMTP host is configured " +
                    "(Notifications:Email:Smtp:Host): their deliveries fail.", waiting);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Could not check for email notification targets.");
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
