using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Qertum.Services.Auth;

namespace Qertum.Tests.Auth;

/// <summary>ML-DSA tokens (RFC 9964) through the real bearer and OpenID Connect handlers, against an identity provider served from memory.</summary>
public sealed class TokenSignatureTests
{
    private const string Issuer = "https://idp.example";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private abstract record Key(string Kid, string Alg)
    {
        public abstract object Jwk { get; }
        public abstract byte[] Sign(byte[] input);
    }

    private sealed record MlDsaKey(string Kid, string Alg, AsymmetricCipherKeyPair Pair) : Key(Kid, Alg)
    {
        public static MlDsaKey Create(string kid, string alg = "ML-DSA-65")
        {
            var generator = new MLDsaKeyPairGenerator();
            generator.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), Parameters(alg)));
            return new MlDsaKey(kid, alg, generator.GenerateKeyPair());
        }

        public static MLDsaParameters Parameters(string alg) => alg switch
        {
            "ML-DSA-44" => MLDsaParameters.ml_dsa_44, "ML-DSA-65" => MLDsaParameters.ml_dsa_65, _ => MLDsaParameters.ml_dsa_87
        };

        public string Pub => Base64UrlEncoder.Encode(((MLDsaPublicKeyParameters)Pair.Public).GetEncoded());
        public override object Jwk => new { kty = "AKP", alg = Alg, use = "sig", kid = Kid, pub = Pub };

        public override byte[] Sign(byte[] input)
        {
            var signer = new MLDsaSigner(Parameters(Alg), deterministic: false);
            signer.Init(true, Pair.Private);
            signer.BlockUpdate(input, 0, input.Length);
            return signer.GenerateSignature();
        }
    }

    private sealed record RsaKey(string Kid, RSA Rsa) : Key(Kid, "RS256")
    {
        public override object Jwk
        {
            get
            {
                var p = Rsa.ExportParameters(false);
                return new { kty = "RSA", alg = Alg, use = "sig", kid = Kid, n = Base64UrlEncoder.Encode(p.Modulus), e = Base64UrlEncoder.Encode(p.Exponent) };
            }
        }

        public override byte[] Sign(byte[] input) => Rsa.SignData(input, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    private static string Token(Key key, string audience = "qertum-api", string issuer = Issuer, int minutes = 5, string? alg = null,
        string? kid = null, string? nonce = null, string scope = "qertum-api")
    {
        var now = DateTimeOffset.UtcNow;
        var claims = new Dictionary<string, object>
        {
            ["iss"] = issuer, ["aud"] = audience, ["sub"] = "alice", ["scope"] = scope,
            ["iat"] = now.AddHours(-1).ToUnixTimeSeconds(), ["exp"] = now.AddMinutes(minutes).ToUnixTimeSeconds()
        };
        if (nonce is not null) claims["nonce"] = nonce;
        var input = Base64UrlEncoder.Encode(JsonSerializer.Serialize(new { alg = alg ?? key.Alg, kid = kid ?? key.Kid, typ = "JWT" }))
                    + "." + Base64UrlEncoder.Encode(JsonSerializer.Serialize(claims));
        return input + "." + Base64UrlEncoder.Encode(key.Sign(Encoding.ASCII.GetBytes(input)));
    }

    /// <summary>The identity provider: discovery, a key set that can change, and a token endpoint.</summary>
    private sealed class Idp : HttpMessageHandler
    {
        public object[] Keys { get; set; } = [];
        public int KeyReads { get; private set; }
        public Func<string>? IdToken { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            object body = request.RequestUri!.AbsolutePath switch
            {
                "/.well-known/openid-configuration" => new
                {
                    issuer = Issuer, jwks_uri = Issuer + "/jwks", authorization_endpoint = Issuer + "/authorize", token_endpoint = Issuer + "/token"
                },
                "/jwks" => new { keys = Read() },
                "/token" => new { access_token = "opaque", token_type = "Bearer", expires_in = 300, id_token = IdToken!() },
                var other => throw new InvalidOperationException(other)
            };
            return Task.FromResult(Ok(body));
        }

        private static HttpResponseMessage Ok(object body) =>
            new(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") };

        private object[] Read()
        {
            KeyReads++;
            return Keys;
        }
    }

    private static async Task<WebApplication> ApiAsync(Idp idp, string policy = "Compatible")
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddQertumJwtAuthentication(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Identity:Authority"] = Issuer, ["Identity:TokenSignatures"] = policy
        }).Build(), isDevelopment: false);
        builder.Services.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o => o.BackchannelHttpHandler = idp);
        builder.Services.AddAuthorization(o => o.AddPolicy("scoped", p => p.RequireAssertion(c =>
            c.Resource is HttpContext http && http.RequestServices.GetRequiredService<IIdentityClaimsMapper>().GetScopes(c.User).Contains("qertum-api"))));
        var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/", (HttpContext c) => c.User.FindFirst("sub")!.Value).RequireAuthorization("scoped");
        await app.StartAsync(Ct);
        return app;
    }

    private static async Task<HttpStatusCode> GetAsync(WebApplication app, string token)
    {
        using var client = app.GetTestClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.GetAsync("/", Ct);
        return response.StatusCode;
    }

    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public async Task AnMlDsaToken_IsAccepted_UnderBothPolicies(string algorithm)
    {
        var key = MlDsaKey.Create("k1", algorithm);
        foreach (var policy in new[] { "Compatible", "PostQuantum" })
        {
            await using var app = await ApiAsync(new Idp { Keys = [key.Jwk] }, policy);
            Assert.Equal(HttpStatusCode.OK, await GetAsync(app, Token(key)));
        }
    }

    [Fact]
    public async Task IssuerAudienceExpiryAndScope_AreEnforced()
    {
        var key = MlDsaKey.Create("k1");
        await using var app = await ApiAsync(new Idp { Keys = [key.Jwk] });

        Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(app, Token(key, issuer: "https://other.example")));
        Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(app, Token(key, audience: "other-api")));
        Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(app, Token(key, minutes: -5)));
        Assert.Equal(HttpStatusCode.Forbidden, await GetAsync(app, Token(key, scope: "profile")));
    }

    [Fact]
    public async Task DuringTheOverlap_BothSignaturesAreAccepted_AndStrictRefusesTheClassicalOne()
    {
        using var rsa = RSA.Create(2048);
        var classical = new RsaKey("old", rsa);
        var key = MlDsaKey.Create("new");
        var idp = new Idp { Keys = [classical.Jwk, key.Jwk] };

        await using (var app = await ApiAsync(idp))
        {
            Assert.Equal(HttpStatusCode.OK, await GetAsync(app, Token(classical)));
            Assert.Equal(HttpStatusCode.OK, await GetAsync(app, Token(key)));
        }
        await using (var strict = await ApiAsync(idp, "PostQuantum"))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(strict, Token(classical)));
            Assert.Equal(HttpStatusCode.OK, await GetAsync(strict, Token(key)));
        }
    }

    [Fact]
    public async Task ASubstitutedAlgorithm_IsRefused()
    {
        using var rsa = RSA.Create(2048);
        var classical = new RsaKey("k1", rsa);
        var key = MlDsaKey.Create("k1");
        await using var app = await ApiAsync(new Idp { Keys = [key.Jwk] });

        foreach (var algorithm in new[] { "ML-DSA-44", "ML-DSA-87", "RS256", "HS256", "none" })
            Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(app, Token(key, alg: algorithm)));
        Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(app, Token(classical)));                    // another key, same kid
        Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(app, Token(classical, alg: "ML-DSA-65")));

        // The public key used as a shared secret.
        var input = Token(key, alg: "HS256").Split('.')[..2];
        var mac = HMACSHA256.HashData(Encoding.ASCII.GetBytes(key.Pub), Encoding.ASCII.GetBytes(string.Join('.', input)));
        Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(app, $"{input[0]}.{input[1]}.{Base64UrlEncoder.Encode(mac)}"));

        var good = Token(key);
        Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(app, good[..good.LastIndexOf('.')] + "."));
        Assert.Equal(HttpStatusCode.OK, await GetAsync(app, good));
    }

    [Fact]
    public async Task AMalformedKeyInTheSet_IsIgnored_AndDoesNotBreakTheOthers()
    {
        var key = MlDsaKey.Create("k1");
        foreach (var bad in new object[]
                 {
                     new { kty = "AKP", alg = "ML-DSA-65", kid = "k1", pub = "AAAA" },
                     new { kty = "AKP", alg = "ML-DSA-65", kid = "k1", pub = "!" + key.Pub[1..] },
                     new { kty = "AKP", alg = "ML-DSA-87", kid = "k1", pub = key.Pub },
                     new { kty = "AKP", kid = "k1", pub = key.Pub },
                     new { kty = "RSA", alg = "ML-DSA-65", kid = "k1", pub = key.Pub },
                     new { kty = "AKP", alg = "ML-DSA-65", kid = "k1", pub = key.Pub, priv = "AAAA" }
                 })
        {
            await using var app = await ApiAsync(new Idp { Keys = [bad] });
            Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(app, Token(key)));

            await using var mixed = await ApiAsync(new Idp { Keys = [bad, key.Jwk] });
            Assert.Equal(HttpStatusCode.OK, await GetAsync(mixed, Token(key)));
        }
    }

    [Fact]
    public async Task ANewKey_IsFetchedWhenItsKidIsUnknown_AndARestartDropsTheRemovedOne()
    {
        var first = MlDsaKey.Create("k1");
        var second = MlDsaKey.Create("k2");
        var idp = new Idp { Keys = [first.Jwk] };
        await using var app = await ApiAsync(idp);
        Assert.Equal(HttpStatusCode.OK, await GetAsync(app, Token(first)));
        Assert.Equal(1, idp.KeyReads);

        idp.Keys = [second.Jwk];
        var status = HttpStatusCode.Unauthorized;
        for (var i = 0; i < 50 && status != HttpStatusCode.OK; i++)   // the refresh runs in the background
        {
            status = await GetAsync(app, Token(second));
            if (status != HttpStatusCode.OK) await Task.Delay(100, Ct);
        }

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal(2, idp.KeyReads);

        // The running host still accepts the removed key for up to an hour (the token library's last known good key set).
        await using var restarted = await ApiAsync(idp);
        Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(restarted, Token(first)));
    }

    [Theory]
    [InlineData("Compatible", false, true)]
    [InlineData("Compatible", true, true)]
    [InlineData("PostQuantum", false, false)]
    [InlineData("PostQuantum", true, true)]
    public async Task TheWebSignIn_ChecksTheIdTokenWithTheSamePolicy(string policy, bool mlDsa, bool accepted)
    {
        using var rsa = RSA.Create(2048);
        Key key = mlDsa ? MlDsaKey.Create("k1") : new RsaKey("k1", rsa);
        var idp = new Idp { Keys = [key.Jwk] };
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie().AddOpenIdConnect(o =>
        {
            o.Authority = Issuer;
            o.ClientId = "qertum-web";
            o.ResponseType = OpenIdConnectResponseType.Code;
            o.BackchannelHttpHandler = idp;
            o.MapInboundClaims = false;
            TokenSignatures.Apply(o.TokenValidationParameters, Enum.Parse<TokenSignaturePolicy>(policy));
            o.Events.OnRemoteFailure = context =>
            {
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                context.HandleResponse();
                return Task.CompletedTask;
            };
        });
        await using var app = builder.Build();
        app.UseAuthentication();
        app.MapGet("/login", () => Results.Challenge(new AuthenticationProperties { RedirectUri = "/" }, [OpenIdConnectDefaults.AuthenticationScheme]));
        await app.StartAsync(Ct);
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://web.example");

        using var login = await client.GetAsync("/login", Ct);
        var query = HttpUtility.ParseQueryString(login.Headers.Location!.Query);
        idp.IdToken = () => Token(key, audience: "qertum-web", nonce: query["nonce"]);
        using var callback = new HttpRequestMessage(HttpMethod.Post, "/signin-oidc")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["code"] = "c", ["state"] = query["state"]! })
        };
        callback.Headers.Add("Cookie", login.Headers.GetValues("Set-Cookie").Select(c => c.Split(';')[0]));
        using var response = await client.SendAsync(callback, Ct);

        Assert.Equal(accepted ? HttpStatusCode.Redirect : HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public void AnUnknownPolicy_StopsTheStart()
    {
        foreach (var value in new[] { "Quantum", "7" })
            Assert.Throws<InvalidOperationException>(() => new ServiceCollection().AddQertumJwtAuthentication(
                new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Identity:Authority"] = Issuer, ["Identity:TokenSignatures"] = value
                }).Build(), isDevelopment: true));
    }

    [Fact]
    public void NoPolicyAcceptsUnsignedOrSharedSecretTokens()
    {
        foreach (var policy in Enum.GetValues<TokenSignaturePolicy>())
            Assert.DoesNotContain(TokenSignatures.Allowed(policy), a => a == "none" || a.StartsWith("HS", StringComparison.Ordinal));
    }

    /// <summary>The web host is not booted in tests (it needs a live identity provider), so its wiring is pinned here.</summary>
    [Fact]
    public void TheWebHost_AppliesItsConfiguredPolicy()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Qertum.sln"))) dir = dir.Parent;
        Assert.Contains("TokenSignatures.Apply(options.TokenValidationParameters, metadata.Value.TokenSignatures);",
            File.ReadAllText(Path.Combine(dir!.FullName, "Qertum.Web", "Program.cs")));
    }
}
