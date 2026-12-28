using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Qertum.Cli.Api;
using Qertum.Cli.Auth;
using Qertum.Services;

namespace Qertum.Cli.Agent;

/// <summary>A report did not get through; it stays queued and is tried again.</summary>
internal sealed class AgentDeliveryException(string message) : Exception(message);

/// <summary>
/// Delivers reports with the agent's own credential. Calls the identity provider's discovery and token addresses and
/// <c>POST /v1/deployment-reports</c>, and nothing else. The token stays in memory.
/// </summary>
internal sealed class AgentReporter : IDisposable
{
    private readonly AgentConfig _config;
    private readonly TimeProvider _clock;
    private readonly HttpClient _identity;
    private readonly HttpClient _api;
    private readonly CertificateRequestsApiClient _client;
    private readonly bool _running;
    private DateTimeOffset _tokenExpires;
    private bool _accessTold;

    public AgentReporter(AgentConfig config, TimeProvider clock, HttpMessageHandler? handler = null, bool running = false)
    {
        (_config, _clock, _running) = (config, clock, running);
        handler ??= CreateHandler(config);
        _identity = Create(handler, null);
        _api = Create(handler, new Uri(config.ApiUrl.TrimEnd('/') + "/"));
        _client = new CertificateRequestsApiClient(_api);
    }

    /// <summary>What the token allows beyond reporting, told once per sign-in; null when nothing new.</summary>
    public IReadOnlyList<string>? ExcessPermissions { get; private set; }

    /// <summary>No redirects: one could carry the client secret to another address.</summary>
    internal static SocketsHttpHandler CreateHandler(AgentConfig config)
    {
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) };
        if (config.Proxy is not null) handler.Proxy = new WebProxy(config.Proxy);
        return handler;
    }

    private static HttpClient Create(HttpMessageHandler handler, Uri? address)
    {
        var client = new HttpClient(handler, disposeHandler: false) { BaseAddress = address, Timeout = TimeSpan.FromSeconds(60) };
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("qca-agent", null));
        return client;
    }

    /// <summary>Sends one report and returns the state Qertum answered.</summary>
    /// <exception cref="AgentDeliveryException">It did not get through and should be tried again.</exception>
    /// <exception cref="ApiProblemException">Qertum refused this report for what it says; sending it again would not help.</exception>
    public async Task<DeploymentReportState> SendAsync(Sighting sighting, CancellationToken ct)
    {
        var body = new DeploymentReportRequest(sighting.Fingerprint, sighting.CertificateNames, sighting.Name, sighting.Address, sighting.Port, sighting.SeenAtUtc,
            _running ? _config.IntervalMinutes : null);
        try
        {
            for (var attempt = 0; ; attempt++)
            {
                if (_tokenExpires <= _clock.GetUtcNow()) await SignInAsync(ct);
                try
                {
                    var answer = await _client.ReportDeploymentAsync(body, ct);
                    ExcessPermissions = _accessTold ? null : answer.ExcessPermissions;
                    _accessTold = true;
                    return answer.State;
                }
                catch (ApiProblemException ex) when (ex.StatusCode == HttpStatusCode.Unauthorized && attempt == 0)
                {
                    _tokenExpires = default;   // expired early or signed with a key since retired: one new token
                }
            }
        }
        catch (ApiProblemException ex) when (ex.StatusCode is not (HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity))
        {
            throw new AgentDeliveryException(ex.StatusCode switch
            {
                HttpStatusCode.Unauthorized => "Qertum refused the agent's token (401)",
                HttpStatusCode.Forbidden => "the agent's client lacks the permission deployments.report (403)",
                HttpStatusCode.NotFound => "Qertum has no reporting address (404): it is older than 1.4.0, or apiUrl is wrong",
                _ => $"Qertum answered {(int)ex.StatusCode}"
            });
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or InvalidOperationException
                                   || ex is OperationCanceledException && !ct.IsCancellationRequested)
        {
            throw new AgentDeliveryException(ex is OperationCanceledException ? "Qertum did not answer in time" : $"Qertum cannot be reached: {ex.Message}");
        }
    }

    private async Task SignInAsync(CancellationToken ct)
    {
        string secret;
        try
        {
            secret = (await File.ReadAllTextAsync(_config.ClientSecretFile, ct)).Trim();   // each time: the secret can be replaced while running
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new AgentDeliveryException($"the client secret file cannot be read: {ex.Message}");
        }

        OidcDiscoveryDocument discovery;
        try
        {
            discovery = await OidcLogin.DiscoverAsync(_identity, _config.IdentityUrl.TrimEnd('/'), ct);
        }
        catch (InvalidOperationException)
        {
            throw new AgentDeliveryException("the identity provider's configuration cannot be read; check identityUrl");
        }
        if (!AgentConfig.IsAllowedUrl(discovery.TokenEndpoint))
            throw new AgentDeliveryException("the identity provider's token address is not https; the secret was not sent");

        using var form = new FormUrlEncodedContent([
            new("grant_type", "client_credentials"), new("client_id", _config.ClientId), new("client_secret", secret), new("scope", _config.Scope)
        ]);
        using var response = await _identity.PostAsync(discovery.TokenEndpoint, form, ct);
        if (!response.IsSuccessStatusCode)
            throw new AgentDeliveryException($"the identity provider refused the agent's client ({(int)response.StatusCode}); check clientId, the secret and scope");
        var token = JsonSerializer.Deserialize(await response.Content.ReadAsStringAsync(ct), CliJsonContext.Default.OidcTokenResponse);
        if (string.IsNullOrEmpty(token?.AccessToken)) throw new AgentDeliveryException("the identity provider returned no token");

        _api.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token.AccessToken);
        _accessTold = false;
        _tokenExpires = _clock.GetUtcNow().AddSeconds(Math.Max(token.ExpiresIn - 60, 30));
    }

    public void Dispose()
    {
        _identity.Dispose();
        _api.Dispose();
    }
}
