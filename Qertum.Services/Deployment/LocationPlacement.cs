using System.Net;
using Qertum.Services.Deployment.Geolocation;
using Qertum.Services.Deployment.Sites;

namespace Qertum.Services.Deployment;

/// <summary>The one rule that places an address: observations and the deployment map both use it.</summary>
public static class LocationPlacement
{
    /// <summary>A site wins (the operator knows the network); otherwise the geolocation of a public address; else null.</summary>
    public static ObservationLocation? Place(IPAddress? address, SitePlace? site, IGeoLocator? geoLocator)
    {
        if (site is not null)
            return new ObservationLocation(LocationSource.Site, site.Site.Name, null, null, site.Latitude, site.Longitude);
        if (address is null || geoLocator?.Locate(address) is not { } geo)
            return null;
        return new ObservationLocation(LocationSource.Geolocation, geo.City ?? geo.Country, geo.CountryCode, geo.City, geo.Latitude, geo.Longitude);
    }
}
