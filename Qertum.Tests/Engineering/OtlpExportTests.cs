using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenTelemetry.Exporter;
using Qertum.ServiceDefaults;

namespace Qertum.Tests.Engineering;

/// <summary>
/// Metrics can leave a process alone, for Prometheus's OTLP receiver, which takes metrics only and
/// only over http/protobuf. The general OTLP endpoint keeps exporting every signal. Each process
/// carries its own service name so Prometheus keeps them apart.
/// </summary>
public sealed class OtlpExportTests
{
    private const string General = "OTEL_EXPORTER_OTLP_ENDPOINT";
    private const string MetricsEndpoint = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT";
    private const string ReceiverPath = "/api/v1/otlp/v1/metrics";

    private static IConfiguration Config(params (string Key, string Value)[] values) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(v => new KeyValuePair<string, string?>(v.Key, v.Value)))
            .Build();

    [Fact]
    public void Resolve_NothingSet_IsNone() =>
        Assert.Equal(OtlpExportMode.None, OtlpExport.Resolve(Config()));

    [Fact]
    public void Resolve_WhitespaceOnly_IsNone() =>
        Assert.Equal(OtlpExportMode.None, OtlpExport.Resolve(Config((General, "  "), (MetricsEndpoint, "  "))));

    [Fact]
    public void Resolve_GeneralEndpoint_IsAllSignals() =>
        Assert.Equal(OtlpExportMode.AllSignals, OtlpExport.Resolve(Config((General, "http://collector:4317"))));

    [Fact]
    public void Resolve_BothSet_IsAllSignals() =>
        Assert.Equal(OtlpExportMode.AllSignals, OtlpExport.Resolve(Config(
            (General, "http://collector:4317"), (MetricsEndpoint, "http://prometheus:9090" + ReceiverPath))));

    [Fact]
    public void Resolve_MetricsEndpointOnly_IsMetricsOnly() =>
        Assert.Equal(OtlpExportMode.MetricsOnly, OtlpExport.Resolve(Config((MetricsEndpoint, "http://prometheus:9090" + ReceiverPath))));

    [Theory]
    [InlineData("Qertum.IdentityService", "identityservice")]
    [InlineData("Qertum.ApiService", "apiservice")]
    [InlineData("Qertum.Web", "webfrontend")]
    [InlineData("Qertum.AcmeService", "acmeservice")]
    [InlineData("Qertum.EstService", "estservice")]
    [InlineData("Qertum.QueueConsumer", "queueconsumer")]
    public void DefaultServiceName_MapsEveryHost(string applicationName, string expected) =>
        Assert.Equal(expected, OtlpExport.DefaultServiceName(applicationName));

    [Fact]
    public void DefaultServiceName_UnknownApp_IsUnchanged() =>
        Assert.Equal("Some.Tool", OtlpExport.DefaultServiceName("Some.Tool"));

    [Fact]
    public async Task MetricsOnly_PostsMetricsAndNothingElse()
    {
        await using var receiver = await Receiver.StartAsync();
        using var host = BuildHost((MetricsEndpoint, receiver.Url + ReceiverPath));
        await host.StartAsync(TestContext.Current.CancellationToken);
        EmitLogAndTrace(host);

        var first = await receiver.WaitForRequestAsync(TimeSpan.FromSeconds(10));
        await Task.Delay(500, TestContext.Current.CancellationToken);
        await host.StopAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(first);
        Assert.All(receiver.Requests, r =>
        {
            Assert.Equal(ReceiverPath, r.Path);
            Assert.Equal("application/x-protobuf", r.ContentType);
        });
        Assert.Contains(receiver.Requests, r => Contains(r.Body, "queueconsumer"));
    }

    [Fact]
    public async Task MetricsOnly_ExplicitServiceName_Wins()
    {
        await using var receiver = await Receiver.StartAsync();
        using var host = BuildHost((MetricsEndpoint, receiver.Url + ReceiverPath), ("OTEL_SERVICE_NAME", "custom-name"));
        await host.StartAsync(TestContext.Current.CancellationToken);

        var first = await receiver.WaitForRequestAsync(TimeSpan.FromSeconds(10));
        await host.StopAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(first);
        Assert.True(Contains(first.Body, "custom-name"));
        Assert.False(Contains(first.Body, "queueconsumer"));
    }

    [Fact]
    public async Task MetricsOnly_SendsTheMetricsHeaders()
    {
        // Prometheus's receiver behind basic auth: the credentials travel in the metrics headers.
        await using var receiver = await Receiver.StartAsync();
        using var host = BuildHost((MetricsEndpoint, receiver.Url + ReceiverPath),
            ("OTEL_EXPORTER_OTLP_METRICS_HEADERS", "Authorization=Basic cHJvbTpzZWNyZXQ="));
        await host.StartAsync(TestContext.Current.CancellationToken);

        var first = await receiver.WaitForRequestAsync(TimeSpan.FromSeconds(10));
        await host.StopAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(first);
        Assert.Equal("Basic cHJvbTpzZWNyZXQ=", first.Authorization);
    }

    [Theory]
    [InlineData(null, OtlpExportProtocol.HttpProtobuf)]
    [InlineData(" ", OtlpExportProtocol.HttpProtobuf)]
    [InlineData("http/protobuf", OtlpExportProtocol.HttpProtobuf)]
    [InlineData("grpc", OtlpExportProtocol.Grpc)]
    public void ApplyMetricsSettings_Protocol(string? configured, OtlpExportProtocol expected)
    {
        var exporter = new OtlpExporterOptions();
        OtlpExport.ApplyMetricsSettings(exporter, Config(
            (MetricsEndpoint, "http://prometheus:9090" + ReceiverPath), ("OTEL_EXPORTER_OTLP_METRICS_PROTOCOL", configured ?? "")));

        Assert.Equal(expected, exporter.Protocol);
        Assert.Equal(new Uri("http://prometheus:9090" + ReceiverPath), exporter.Endpoint);
    }

    [Fact]
    public void ApplyMetricsSettings_UnsupportedProtocol_Throws()
    {
        // http/json is a valid OTLP protocol the .NET exporter cannot send: refuse it at start-up
        // instead of exporting nothing.
        var error = Assert.Throws<InvalidOperationException>(() => OtlpExport.ApplyMetricsSettings(new OtlpExporterOptions(), Config(
            (MetricsEndpoint, "http://prometheus:9090" + ReceiverPath), ("OTEL_EXPORTER_OTLP_METRICS_PROTOCOL", "http/json"))));

        Assert.Contains("OTEL_EXPORTER_OTLP_METRICS_PROTOCOL", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AllSignals_WithTheComposeFilesEmptyMetricsSettings_StillExports()
    {
        // Both compose files pass the metrics settings through as empty strings when unset.
        await using var receiver = await Receiver.StartAsync();
        using var host = BuildHost((General, receiver.Url), ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
            (MetricsEndpoint, ""), ("OTEL_EXPORTER_OTLP_METRICS_HEADERS", ""));
        await host.StartAsync(TestContext.Current.CancellationToken);

        var first = await receiver.WaitForRequestAsync(TimeSpan.FromSeconds(10));
        await host.StopAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(first);
        Assert.Contains(receiver.Requests, r => r.Path == "/v1/metrics");
    }

    [Fact]
    public async Task MetricsOnly_UnreachableEndpoint_HostKeepsRunning()
    {
        // Port 9 (discard) on loopback: nothing listens there in the test environment.
        using var host = BuildHost((MetricsEndpoint, "http://127.0.0.1:9" + ReceiverPath));
        await host.StartAsync(TestContext.Current.CancellationToken);
        await Task.Delay(1000, TestContext.Current.CancellationToken);
        await host.StopAsync(TestContext.Current.CancellationToken);
    }

    private static IHost BuildHost(params (string Key, string Value)[] settings)
    {
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
        {
            EnvironmentName = "Test",
            ApplicationName = "Qertum.QueueConsumer",
        });
        builder.Configuration.AddInMemoryCollection(
            settings.Select(s => new KeyValuePair<string, string?>(s.Key, s.Value))
                .Append(new("OTEL_METRIC_EXPORT_INTERVAL", "200")));
        builder.AddServiceDefaults();
        return builder.Build();
    }

    private static void EmitLogAndTrace(IHost host)
    {
        host.Services.GetRequiredService<ILogger<OtlpExportTests>>().LogWarning("must not be exported");
        using var source = new ActivitySource("Qertum.QueueConsumer");
        using var activity = source.StartActivity("must not be exported");
    }

    private static bool Contains(byte[] body, string text) =>
        body.AsSpan().IndexOf(Encoding.UTF8.GetBytes(text)) >= 0;

    private sealed record Received(string Path, string? ContentType, byte[] Body, string? Authorization);

    private sealed class Receiver : IAsyncDisposable
    {
        private readonly WebApplication _app;
        private readonly TaskCompletionSource<Received> _first = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ConcurrentQueue<Received> Requests { get; } = new();
        public string Url { get; private set; } = "";

        private Receiver(WebApplication app) => _app = app;

        public static async Task<Receiver> StartAsync()
        {
            var builder = WebApplication.CreateSlimBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            var app = builder.Build();
            var receiver = new Receiver(app);
            app.Run(async context =>
            {
                using var buffer = new MemoryStream();
                await context.Request.Body.CopyToAsync(buffer);
                var received = new Received(context.Request.Path, context.Request.ContentType, buffer.ToArray(),
                    context.Request.Headers.Authorization.FirstOrDefault());
                receiver.Requests.Enqueue(received);
                receiver._first.TrySetResult(received);
                context.Response.StatusCode = StatusCodes.Status200OK;
            });
            await app.StartAsync();
            receiver.Url = app.Services.GetRequiredService<IServer>().Features.GetRequiredFeature<IServerAddressesFeature>().Addresses.First();
            return receiver;
        }

        public async Task<Received?> WaitForRequestAsync(TimeSpan timeout)
        {
            var done = await Task.WhenAny(_first.Task, Task.Delay(timeout));
            return done == _first.Task ? _first.Task.Result : null;
        }

        public async ValueTask DisposeAsync()
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }
    }
}
