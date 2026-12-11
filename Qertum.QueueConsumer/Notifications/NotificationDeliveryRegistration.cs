using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Qertum.QueueConsumer;

internal static class NotificationDeliveryRegistration
{
    /// <summary>The delivery loop and one sender per channel. A second sender for a channel fails startup.</summary>
    internal static IServiceCollection AddNotificationDelivery(this IServiceCollection services)
    {
        services.TryAddSingleton<IWebhookDnsResolver, SystemWebhookDnsResolver>();
        services.TryAddSingleton<IWebhookSocketConnector, SocketWebhookConnector>();
        services.AddHttpClient<WebhookSender>()
            .ConfigurePrimaryHttpMessageHandler(sp => WebhookDestinationHttpHandler.Create(
                sp.GetRequiredService<IWebhookDnsResolver>(), sp.GetRequiredService<IWebhookSocketConnector>()));
        services.AddSingleton<INotificationSender>(sp => sp.GetRequiredService<WebhookSender>());
        // No HttpClient request logging: it writes the full URL, and a Slack webhook's path is its token.
        services.AddHttpClient<SlackSender>()
            .RemoveAllLoggers()
            .ConfigurePrimaryHttpMessageHandler(sp => WebhookDestinationHttpHandler.Create(
                sp.GetRequiredService<IWebhookDnsResolver>(), sp.GetRequiredService<IWebhookSocketConnector>()));
        services.AddSingleton<INotificationSender>(sp => sp.GetRequiredService<SlackSender>());
        services.AddSingleton<ISmtpTransport, MailKitSmtpTransport>();
        services.AddSingleton<INotificationSender, EmailSender>();
        services.AddHostedService<SmtpConfigurationCheck>();
        services.AddSingleton<NotificationDeliveryService>();
        services.AddHostedService(sp => sp.GetRequiredService<NotificationDeliveryService>());
        return services;
    }
}
