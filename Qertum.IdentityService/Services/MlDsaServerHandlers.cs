using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;
using static OpenIddict.Server.OpenIddictServerHandlers;

namespace Qertum.IdentityService.Services;

/// <summary>What OpenIddict does not do itself for ML-DSA signing keys: discovery, the key set and the ID token's digests.</summary>
internal static class MlDsaServerHandlers
{
    public static void AddMlDsaSigning(this OpenIddictServerBuilder options)
    {
        // Discovery: name the algorithm new ID tokens are signed with.
        options.AddEventHandler<HandleConfigurationRequestContext>(h => h.UseInlineHandler(context =>
        {
            if (Keys(context.Options).Any()) context.IdTokenSigningAlgorithms.Add(MlDsaSigningKey.Algorithm);
            return default;
        }));

        // Key set: OpenIddict skips keys that are neither RSA nor ECDSA.
        options.AddEventHandler<ApplyJsonWebKeySetResponseContext>(h => h.UseInlineHandler(context =>
        {
            var own = Keys(context.Options).Select(k => k.PublicJwk).ToList();
            if (own.Count == 0 || !string.IsNullOrEmpty(context.Response.Error)) return default;
            var published = context.Response["keys"] is { } keys && (JsonElement)keys is { ValueKind: JsonValueKind.Array } array
                ? array.EnumerateArray().Select(k => (object)k).ToList() : [];
            context.Response["keys"] = JsonSerializer.SerializeToElement(published.Concat(own));
            return default;
        }));

        // at_hash: no digest is defined for ML-DSA, and the claim is optional in the flows this provider allows (the code
        // and device flows; OpenID Connect Core 3.1.3.6). OpenIddict's own handler throws for it, so it runs for RSA only.
        options.RemoveEventHandler(AttachTokenDigests.Descriptor);
        options.AddEventHandler<ProcessSignInContext>(h => h
            .AddFilter<OpenIddictServerHandlerFilters.RequireIdentityTokenGenerated>()
            .UseInlineHandler(context => context.Options.SigningCredentials[0].Key is MlDsaSigningKey
                ? default : new AttachTokenDigests().HandleAsync(context))
            .SetOrder(AttachTokenDigests.Descriptor.Order));
    }

    private static IEnumerable<MlDsaSigningKey> Keys(OpenIddictServerOptions options) =>
        options.SigningCredentials.Select(c => c.Key).OfType<MlDsaSigningKey>();
}
