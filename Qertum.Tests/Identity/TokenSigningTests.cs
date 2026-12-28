using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Web;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using Qertum.IdentityService.Configuration;
using Qertum.IdentityService.Services;
using Qertum.IdentityService.Services.Audit;
using Qertum.IdentityService.Stores;
using Qertum.ServiceDefaults.Secrets;
using Qertum.Services.Auth;
using static Qertum.Tests.Identity.IdentityHostTestKit;

namespace Qertum.Tests.Identity;

/// <summary>Token signing with ML-DSA-65: every grant, restart, rotation, and the move from RS256 and back, on the real host.</summary>
public sealed class TokenSigningTests : IDisposable
{
    private const string MlDsa = "ML-DSA-65";
    private const string Password = "Signing-Test-1!";
    private readonly List<string> _dataPaths = [];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        foreach (var dir in _dataPaths)
        {
            try { Directory.Delete(dir, recursive: true); } catch { /* best effort */ }
        }
    }

    private string DataPath()
    {
        var dir = Directory.CreateTempSubdirectory("idp-signing-").FullName;
        _dataPaths.Add(dir);
        return dir;
    }

    private static WebApplicationFactory<IdentityServiceProgram> Host(string dataPath, TimeProvider? clock = null, string signing = MlDsa) =>
        CreateFactory(dataPath, clock, seedTestClients: true, signing);

    private static async Task UserAsync(WebApplicationFactory<IdentityServiceProgram> factory) =>
        await factory.Services.GetRequiredService<JsonUserStore>().CreateUserAsync("signer", "signer@t.local", "signer", Password, ["viewer"], false, Ct);

    private static async Task<List<JsonElement>> KeysAsync(HttpClient client) =>
        [.. (await client.GetFromJsonAsync<JsonElement>("/.well-known/jwks", Ct)).GetProperty("keys").EnumerateArray()];

    private static async Task<List<string>> AlgorithmsAsync(HttpClient client) =>
        [.. (await KeysAsync(client)).Select(k => k.GetProperty("alg").GetString()!)];

    private static async Task<string> ClientTokenAsync(HttpClient client)
    {
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_id"] = "qertum-test-m2m", ["client_secret"] = "test-m2m-secret", ["scope"] = "qertum-api"
        });
        using var response = await client.PostAsync("/connect/token", form, Ct);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("access_token").GetString()!;
    }

    private static string Alg(string token) => new JsonWebToken(token).Alg;

    /// <summary>Validates <paramref name="token"/> the way the API and the web UI do, with the published key set only.</summary>
    private static async Task AssertValidAsync(HttpClient client, string token, string audience, TokenSignaturePolicy policy = TokenSignaturePolicy.PostQuantum)
    {
        var parameters = new TokenValidationParameters
        {
            ValidAudience = audience, ValidateIssuer = false, ValidateLifetime = false,
            IssuerSigningKeys = new JsonWebKeySet(await client.GetStringAsync("/.well-known/jwks", Ct)).GetSigningKeys()
        };
        TokenSignatures.Apply(parameters, policy);
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, parameters);
        Assert.True(result.IsValid, result.Exception?.Message);
    }

    private static async Task<HttpStatusCode> UserInfoAsync(HttpClient client, string accessToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        using var response = await client.SendAsync(request, Ct);
        return response.StatusCode;
    }

    /// <summary>Checks now. The result does not matter: moving the clock also wakes the host's own check, which may win.</summary>
    private static async Task CheckAsync(WebApplicationFactory<IdentityServiceProgram> factory) =>
        await factory.Services.GetRequiredService<IdentityCertificateRotationService>().CheckOnceAsync(Ct);

    [Fact]
    public async Task EveryGrant_IssuesMlDsaTokens_ThatTheApiAndWebAccept()
    {
        using var factory = Host(DataPath());
        using var client = CreateClient(factory);
        await UserAsync(factory);

        var discovery = await client.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration", Ct);
        Assert.Equal([MlDsa], discovery.GetProperty("id_token_signing_alg_values_supported").EnumerateArray().Select(a => a.GetString()));

        await AssertValidAsync(client, await ClientTokenAsync(client), "qertum-api");

        var device = await ObtainTokenResponseViaDeviceFlowAsync(client, "signer", Password, Ct);
        var access = device.GetProperty("access_token").GetString()!;
        var id = device.GetProperty("id_token").GetString()!;
        await AssertValidAsync(client, access, "qertum-api");
        await AssertValidAsync(client, id, "qca");
        Assert.False(new JsonWebToken(id).TryGetPayloadValue<string>("at_hash", out _));
        Assert.Equal(HttpStatusCode.OK, await UserInfoAsync(client, access));

        using var refreshed = await RefreshAsync(client, device.GetProperty("refresh_token").GetString()!, Ct);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        await AssertValidAsync(client, (await refreshed.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("access_token").GetString()!, "qertum-api");

        // The browser sign-in (the session cookie is still there from the device approval).
        const string redirect = "https://localhost:7077/signin-oidc";
        using var authorize = await client.GetAsync("/connect/authorize?client_id=qertum-web&response_type=code&state=s&nonce=n" +
            "&scope=" + Uri.EscapeDataString("openid profile") + "&redirect_uri=" + Uri.EscapeDataString(redirect) +
            "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256", Ct);
        Assert.Equal(HttpStatusCode.Found, authorize.StatusCode);
        var code = HttpUtility.ParseQueryString(authorize.Headers.Location!.Query)["code"];
        Assert.NotNull(code);
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["client_id"] = "qertum-web", ["code"] = code, ["redirect_uri"] = redirect,
            ["code_verifier"] = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        });
        using var login = await client.PostAsync("/connect/token", form, Ct);
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        await AssertValidAsync(client, (await login.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("id_token").GetString()!, "qertum-web");
    }

    [Fact]
    public async Task TheDefault_StaysRs256_WithItsTokenHash()
    {
        var dataPath = DataPath();
        using var factory = CreateFactory(dataPath, seedTestClients: true);
        using var client = CreateClient(factory);
        await UserAsync(factory);

        var tokens = await ObtainTokenResponseViaDeviceFlowAsync(client, "signer", Password, Ct);

        Assert.Equal("RS256", Alg(tokens.GetProperty("access_token").GetString()!));
        Assert.True(new JsonWebToken(tokens.GetProperty("id_token").GetString()!).TryGetPayloadValue<string>("at_hash", out _));
        Assert.Equal(["RS256"], await AlgorithmsAsync(client));
        Assert.False(File.Exists(Path.Combine(dataPath, "token-signing.json")));
        Assert.Empty(Directory.GetFiles(Path.Combine(dataPath, "keys"), "mldsa-*"));
    }

    [Fact]
    public async Task TheKeySet_IsPublicOnly_AndTheFileIsEncrypted_AndARestartKeepsTheKey()
    {
        var dataPath = DataPath();
        JsonElement key;
        using (var factory = Host(dataPath))
        using (var client = CreateClient(factory))
        {
            key = Assert.Single(await KeysAsync(client));
            Assert.Equal(["alg", "kid", "kty", "pub", "use"], key.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
            var credential = factory.Services.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>().CurrentValue.SigningCredentials[0];
            Assert.DoesNotContain("priv", JsonSerializer.Serialize(((MlDsaSigningKey)credential.Key).PublicJwk));
        }

        var file = Assert.Single(Directory.GetFiles(Path.Combine(dataPath, "keys"), "mldsa-signing-*.key"));
        var stored = File.ReadAllBytes(file);
        Assert.DoesNotContain("Seed", System.Text.Encoding.Latin1.GetString(stored));
        if (!OperatingSystem.IsWindows()) Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(file));

        using var again = Host(dataPath);
        using var second = CreateClient(again);
        Assert.Equal(key.GetProperty("kid").GetString(), Assert.Single(await KeysAsync(second)).GetProperty("kid").GetString());
    }

    [Fact]
    public async Task Migration_KeepsOldTokensWorking_NeverSignsWithRsaAgain_AndEndsAtTheCutoff()
    {
        var dataPath = DataPath();
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        string access, refresh;
        using (var before = Host(dataPath, clock, "RS256"))
        using (var client = CreateClient(before))
        {
            await UserAsync(before);
            (access, refresh) = await ObtainTokensViaDeviceFlowAsync(client, "signer", Password, Ct);
            Assert.Equal("RS256", Alg(access));
        }

        using var factory = Host(dataPath, clock);
        using var migrated = CreateClient(factory);
        Assert.Equal(["ML-DSA-65", "RS256"], (await AlgorithmsAsync(migrated)).Order(StringComparer.Ordinal));
        Assert.Equal(HttpStatusCode.OK, await UserInfoAsync(migrated, access));
        await AssertValidAsync(migrated, access, "qertum-api", TokenSignaturePolicy.Compatible);
        using var refreshed = await RefreshAsync(migrated, refresh, Ct);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        Assert.Equal(MlDsa, Alg((await refreshed.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("access_token").GetString()!));
        Assert.Equal(MlDsa, Alg(await ClientTokenAsync(migrated)));
        Assert.Contains("RS256 -> ML-DSA-65", string.Concat(Directory.GetFiles(Path.Combine(dataPath, "audit-logs")).Select(ReadShared)));

        // The retired RSA key has no private part, so nothing can sign with it.
        var options = factory.Services.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>().CurrentValue;
        Assert.Equal(PrivateKeyStatus.DoesNotExist, ((AsymmetricSecurityKey)options.SigningCredentials[1].Key).PrivateKeyStatus);
        Assert.True(options.RefreshTokenLifetime < TokenSigningState.Overlap);

        clock.Advance(TokenSigningState.Overlap - TimeSpan.FromMinutes(1));
        await CheckAsync(factory);
        Assert.Equal(2, (await KeysAsync(migrated)).Count);
        clock.Advance(TimeSpan.FromMinutes(1));
        await CheckAsync(factory);
        Assert.Equal([MlDsa], await AlgorithmsAsync(migrated));
    }

    [Fact]
    public async Task GoingBackToRs256_KeepsMlDsaTokensWorking_ForTheSameOverlap()
    {
        var dataPath = DataPath();
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        string access;
        using (var first = Host(dataPath, clock))
        using (var client = CreateClient(first))
        {
            await UserAsync(first);
            (access, _) = await ObtainTokensViaDeviceFlowAsync(client, "signer", Password, Ct);
        }

        using var factory = Host(dataPath, clock, "RS256");
        using var back = CreateClient(factory);
        Assert.Equal("RS256", Alg(await ClientTokenAsync(back)));
        Assert.Equal(HttpStatusCode.OK, await UserInfoAsync(back, access));

        clock.Advance(TokenSigningState.Overlap);
        await CheckAsync(factory);
        Assert.Equal(["RS256"], await AlgorithmsAsync(back));
    }

    [Fact]
    public async Task ARunningHost_RotatesTheKey_WhileTokensAreIssued_AndRetiresTheOldOne()
    {
        var dataPath = DataPath();
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        using var factory = Host(dataPath, clock);
        using var client = CreateClient(factory);
        var oldToken = await ClientTokenAsync(client);
        var oldKid = new JsonWebToken(oldToken).Kid;

        clock.Advance(TimeSpan.FromDays(1825 - 90));
        var issuing = Enumerable.Range(0, 24).Select(_ => Task.Run(() => ClientTokenAsync(client), Ct)).ToList();
        await CheckAsync(factory);
        foreach (var token in await Task.WhenAll(issuing)) await AssertValidAsync(client, token, "qertum-api");

        var newToken = await ClientTokenAsync(client);
        Assert.NotEqual(oldKid, new JsonWebToken(newToken).Kid);
        await AssertValidAsync(client, oldToken, "qertum-api");
        Assert.Equal(2, (await KeysAsync(client)).Count);

        clock.Advance(TimeSpan.FromDays(90));
        await CheckAsync(factory);
        Assert.Equal(new JsonWebToken(newToken).Kid, Assert.Single(await KeysAsync(client)).GetProperty("kid").GetString());
    }

    [Fact]
    public void WithoutItsSecretStorage_TheProviderDoesNotFallBackToRsa()
    {
        var dataPath = DataPath();
        var source = new IdentityCertificateSource(dataPath, new IdentityServiceOptions { TokenSigningAlgorithm = MlDsa },
            new UnavailableProtector(), TimeProvider.System);

        Assert.Throws<InvalidOperationException>(() => source.Ensure());
        Assert.Empty(Directory.GetFiles(Path.Combine(dataPath, "keys")));
    }

    [Theory]
    [InlineData("{")]
    [InlineData("null")]
    [InlineData("""{"Algorithm":"none","SinceUtc":null}""")]
    public void ADamagedStateFile_StopsTheStart(string content)
    {
        var dataPath = DataPath();
        File.WriteAllText(Path.Combine(dataPath, "token-signing.json"), content);

        Assert.Throws<InvalidOperationException>(() => TokenSigningState.Apply(dataPath, MlDsa, DateTimeOffset.UtcNow));
    }

    [Theory]
    [InlineData("RS256", true)]
    [InlineData("ML-DSA-65", true)]
    [InlineData("ML-DSA-87", false)]
    [InlineData("", false)]
    public void OnlyTheTwoAlgorithmsAreAccepted(string value, bool valid)
    {
        var options = new IdentityServiceOptions { Authority = Authority, TokenSigningAlgorithm = value };
        var error = Record.Exception(() => options.Validate(isDevelopment: false));

        if (valid) Assert.Null(error);
        else Assert.Contains("IdentityService:TokenSigningAlgorithm", Assert.IsType<InvalidOperationException>(error).Message);
    }

    [Fact]
    public void TheAuditFilter_ListsTheNewAction() =>
        Assert.Contains(IdentityAuditActions.TokenSigningChanged, IdentityAuditActions.All);

    /// <summary>Every token payload in the provider's database, and what each compact JWE there was wrapped with.</summary>
    private static async Task<List<string>> StoredKeyWrapsAsync(WebApplicationFactory<IdentityServiceProgram> factory)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<OpenIddict.Abstractions.IOpenIddictTokenManager>();
        var wraps = new List<string>();
        await foreach (var token in tokens.ListAsync(cancellationToken: Ct))
            if (await tokens.GetPayloadAsync(token, Ct) is { } payload) wraps.Add(Wrap(payload));
        return wraps;
    }

    private static string Wrap(string token)
    {
        Assert.Equal(5, token.Split('.').Length);   // an encrypted token, never a readable one
        return new JsonWebToken(token).Alg;
    }

    [Theory]
    [InlineData("RS256")]
    [InlineData(MlDsa)]
    public async Task Grants_AreEncryptedWithAes_NeverRsa_UnderBothSigningAlgorithms(string signing)
    {
        var dataPath = DataPath();
        using var factory = Host(dataPath, signing: signing);
        using var client = CreateClient(factory);
        await UserAsync(factory);

        var (_, refresh) = await ObtainTokensViaDeviceFlowAsync(client, "signer", Password, Ct);

        Assert.Equal("A256KW", Wrap(refresh));
        Assert.All(await StoredKeyWrapsAsync(factory), wrap => Assert.Equal("A256KW", wrap));
        Assert.Empty(Directory.GetFiles(Path.Combine(dataPath, "keys"), "encryption*"));
        Assert.DoesNotContain(await KeysAsync(client), k => k.GetProperty("kty").GetString() == "oct");
    }

    [Fact]
    public async Task ARefreshToken_SurvivesARestoreToAnotherPath_AndNotARevocation()
    {
        var dataPath = DataPath();
        string refresh;
        using (var factory = Host(dataPath))
        using (var client = CreateClient(factory))
        {
            await UserAsync(factory);
            (_, refresh) = await ObtainTokensViaDeviceFlowAsync(client, "signer", Password, Ct);
        }
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        var restored = DataPath();
        foreach (var file in Directory.GetFiles(dataPath, "*", SearchOption.AllDirectories))
        {
            var target = Path.Combine(restored, Path.GetRelativePath(dataPath, file));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(file, target, overwrite: true);
        }

        using var again = Host(restored);
        using var second = CreateClient(again);
        using var response = await RefreshAsync(second, refresh, Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var renewed = (await response.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("refresh_token").GetString()!;

        using var form = new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = "qca", ["token"] = renewed });
        using var revoked = await second.PostAsync("/connect/revoke", form, Ct);
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        using var refused = await RefreshAsync(second, renewed, Ct);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
    }

    [Fact]
    public async Task GrantsWrappedWithRsa_StillDecryptAfterTheUpgrade_UntilTheCutoff()
    {
        var dataPath = DataPath();
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        using var factory = Host(dataPath, clock);
        var protector = SecretProtectorFactory.Create(dataPath);
        var keys = Path.Combine(dataPath, "keys");
        var certificate = IdentityCertificateStore.EnsureCertificates(keys, IdentityCertificateStore.EncryptionRole, "CN=Legacy",
            TimeSpan.FromDays(1825), TimeSpan.FromDays(90), clock.GetUtcNow(), protector)[0];
        using var client = CreateClient(factory);
        await CheckAsync(factory);

        var options = factory.Services.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>();
        Assert.Equal(["A256KW", SecurityAlgorithms.RsaOAEP], options.CurrentValue.EncryptionCredentials.Select(c => c.Alg));

        // What an earlier version issued: a payload wrapped to the RSA certificate.
        var legacy = new JsonWebTokenHandler().EncryptToken("a.b.c", new EncryptingCredentials(new X509SecurityKey(certificate),
            SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256CbcHmacSha512));
        Assert.Equal("a.b.c", new JsonWebTokenHandler().DecryptToken(new JsonWebToken(legacy),
            new TokenValidationParameters { TokenDecryptionKeys = options.CurrentValue.TokenValidationParameters.TokenDecryptionKeys }));

        clock.Advance(TokenSigningState.Overlap);
        await CheckAsync(factory);
        Assert.Equal(["A256KW"], options.CurrentValue.EncryptionCredentials.Select(c => c.Alg));
        Assert.Throws<SecurityTokenDecryptionFailedException>(() => new JsonWebTokenHandler().DecryptToken(new JsonWebToken(legacy),
            new TokenValidationParameters { TokenDecryptionKeys = options.CurrentValue.TokenValidationParameters.TokenDecryptionKeys }));
    }

    [Fact]
    public async Task TheGrantKey_Rotates_AndTheOldOneStillDecrypts()
    {
        var dataPath = DataPath();
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        using var factory = Host(dataPath, clock);
        using var client = CreateClient(factory);
        await UserAsync(factory);
        await CheckAsync(factory);   // makes the first key now
        clock.Advance(TimeSpan.FromDays(1825 - 95));
        await CheckAsync(factory);
        var (_, refresh) = await ObtainTokensViaDeviceFlowAsync(client, "signer", Password, Ct);

        clock.Advance(TimeSpan.FromDays(6));
        await CheckAsync(factory);

        var options = factory.Services.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>().CurrentValue;
        Assert.Equal(2, options.EncryptionCredentials.Count);
        using var response = await RefreshAsync(client, refresh, Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var renewed = (await response.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("refresh_token").GetString()!;
        Assert.NotEqual(new JsonWebToken(refresh).Kid, new JsonWebToken(renewed).Kid);
    }

    private static string ReadShared(string path)
    {
        using var reader = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
        return reader.ReadToEnd();
    }

    private sealed class UnavailableProtector : ISecretProtector
    {
        public byte[] Protect(byte[] plaintext) => throw new InvalidOperationException("The TPM does not answer.");
        public byte[] Unprotect(byte[] ciphertext) => throw new InvalidOperationException("The TPM does not answer.");
    }
}
