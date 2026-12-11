using Microsoft.Extensions.Configuration;
using OpenTelemetry.Exporter;

namespace Qertum.ServiceDefaults;

/// <summary>Which OpenTelemetry signals a process exports over OTLP.</summary>
public enum OtlpExportMode
{
    /// <summary>Nothing leaves the process.</summary>
    None,

    /// <summary>Metrics, traces and logs go to <c>OTEL_EXPORTER_OTLP_ENDPOINT</c> (a collector, the Aspire dashboard).</summary>
    AllSignals,

    /// <summary>
    /// Only metrics go to <c>OTEL_EXPORTER_OTLP_METRICS_ENDPOINT</c>. Prometheus 3.x's OTLP receiver takes
    /// metrics and nothing else, so traces and logs stay in the process.
    /// </summary>
    MetricsOnly,
}

/// <summary>OTLP export choices made from the standard <c>OTEL_*</c> settings.</summary>
public static class OtlpExport
{
    /// <summary>The general endpoint: every signal.</summary>
    public const string EndpointKey = "OTEL_EXPORTER_OTLP_ENDPOINT";

    /// <summary>The metrics-only endpoint, e.g. Prometheus's <c>/api/v1/otlp/v1/metrics</c>.</summary>
    public const string MetricsEndpointKey = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT";

    /// <summary>The metrics protocol; unset means http/protobuf in metrics-only mode.</summary>
    public const string MetricsProtocolKey = "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL";

    /// <summary>Headers for the metrics endpoint, e.g. <c>Authorization=Basic …</c> for a receiver behind basic auth.</summary>
    public const string MetricsHeadersKey = "OTEL_EXPORTER_OTLP_METRICS_HEADERS";

    /// <summary>An explicit service name, which wins over <see cref="DefaultServiceName"/>.</summary>
    public const string ServiceNameKey = "OTEL_SERVICE_NAME";

    private static readonly Dictionary<string, string> ResourceNames = new(StringComparer.Ordinal)
    {
        ["Qertum.IdentityService"] = "identityservice",
        ["Qertum.ApiService"] = "apiservice",
        ["Qertum.Web"] = "webfrontend",
        ["Qertum.AcmeService"] = "acmeservice",
        ["Qertum.EstService"] = "estservice",
        ["Qertum.QueueConsumer"] = "queueconsumer",
    };

    /// <summary>
    /// The general endpoint wins and keeps its behaviour (every signal through <c>UseOtlpExporter</c>);
    /// the metrics endpoint alone exports metrics only. A blank value counts as unset.
    /// </summary>
    public static OtlpExportMode Resolve(IConfiguration configuration)
    {
        if (!string.IsNullOrWhiteSpace(configuration[EndpointKey]))
            return OtlpExportMode.AllSignals;
        return string.IsNullOrWhiteSpace(configuration[MetricsEndpointKey]) ? OtlpExportMode.None : OtlpExportMode.MetricsOnly;
    }

    /// <summary>
    /// Applies the metrics-only settings to the OTLP exporter. OpenTelemetry 1.21.0's
    /// <c>AddOtlpExporter</c> reads only the general <c>OTEL_EXPORTER_OTLP_*</c> keys, so the
    /// metrics-specific endpoint, protocol and headers are set here. The endpoint is used as given
    /// (the full receiver path). The protocol defaults to http/protobuf, the only one Prometheus takes;
    /// a protocol the exporter cannot send fails start-up instead of exporting nothing.
    /// </summary>
    public static void ApplyMetricsSettings(OtlpExporterOptions exporter, IConfiguration configuration)
    {
        exporter.Endpoint = new Uri(configuration[MetricsEndpointKey]!.Trim());
        exporter.Protocol = configuration[MetricsProtocolKey]?.Trim() switch
        {
            null or "" or "http/protobuf" => OtlpExportProtocol.HttpProtobuf,
            "grpc" => OtlpExportProtocol.Grpc,
            var other => throw new InvalidOperationException(
                $"{MetricsProtocolKey} '{other}' is not supported: use http/protobuf (Prometheus) or grpc."),
        };
        var headers = configuration[MetricsHeadersKey];
        if (!string.IsNullOrWhiteSpace(headers))
            exporter.Headers = headers.Trim();
    }

    /// <summary>
    /// The service name a host reports when <c>OTEL_SERVICE_NAME</c> is unset: its AppHost resource name,
    /// the name Aspire gives it, so a deployment and the local stack label processes alike. Without it
    /// every process reports <c>unknown_service:dotnet</c> and Prometheus merges their series.
    /// </summary>
    public static string DefaultServiceName(string applicationName) =>
        ResourceNames.TryGetValue(applicationName, out var name) ? name : applicationName;
}
