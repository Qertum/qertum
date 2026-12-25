using System.Collections.Concurrent;
using System.Globalization;

namespace Qertum.Tests.Docker;

/// <summary>
/// Records every request with its start time (UTC) and how long the headers and the whole body took, so a request
/// that never completes is named in the failure. Queries are left out: they carry authorization codes.
/// </summary>
internal sealed class RequestLogHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
{
    private readonly ConcurrentQueue<string> _lines = new();

    public IReadOnlyCollection<string> Lines => _lines;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var clock = TimeProvider.System;
        var started = clock.GetTimestamp();
        var name = string.Create(CultureInfo.InvariantCulture,
            $"{clock.GetUtcNow():HH:mm:ss.fff} {request.Method} {request.RequestUri?.GetLeftPart(UriPartial.Path)}");
        string Elapsed() => clock.GetElapsedTime(started).TotalSeconds.ToString("0.000", CultureInfo.InvariantCulture) + " s";

        var progress = "no response headers";
        HttpResponseMessage? response = null;
        try
        {
            response = await base.SendAsync(request, cancellationToken);
            progress = $"{(int)response.StatusCode}, headers after {Elapsed()}";
            await response.Content.LoadIntoBufferAsync(cancellationToken);
            _lines.Enqueue($"{name}: {progress}, complete after {Elapsed()}");
            return response;
        }
        catch (Exception ex)
        {
            // Pending work items tell a starved test process from a server that did not answer.
            _lines.Enqueue($"{name}: {progress}, {ex.GetType().Name} after {Elapsed()} " +
                $"(thread pool: {ThreadPool.ThreadCount} threads, {ThreadPool.PendingWorkItemCount} pending)");
            response?.Dispose();
            throw;
        }
    }
}
