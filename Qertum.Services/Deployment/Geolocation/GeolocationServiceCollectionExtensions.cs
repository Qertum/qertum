using Microsoft.Extensions.DependencyInjection;

namespace Qertum.Services.Deployment.Geolocation;

/// <summary>Registration of the embedded geolocation database (ApiService only).</summary>
public static class GeolocationServiceCollectionExtensions
{
    /// <summary>Binds <c>Geolocation</c>, registers the singleton <see cref="IGeoLocator"/> and the deployment map that uses it.</summary>
    public static IServiceCollection AddGeolocation(this IServiceCollection services)
    {
        services.AddOptions<GeolocationOptions>().BindConfiguration(GeolocationOptions.SectionName)
            .Validate(o => o.DatabasePath is not null, "Geolocation:DatabasePath must be a string (empty turns geolocation off).")
            .ValidateOnStart();
        services.AddSingleton<IGeoLocator, GeoLocator>();
        services.AddScoped<Map.DeploymentMapService>();
        return services;
    }
}
