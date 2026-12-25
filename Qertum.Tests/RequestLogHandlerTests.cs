using System.Net;
using Qertum.Tests.Docker;

namespace Qertum.Tests;

public sealed class RequestLogHandlerTests
{
    [Fact]
    public async Task EveryRequestIsLogged_AndTheOneThatHungIsNamed()
    {
        var ct = TestContext.Current.CancellationToken;
        using var log = new RequestLogHandler(new Stub());
        using var client = new HttpClient(log) { Timeout = TimeSpan.FromMilliseconds(200) };

        using (await client.GetAsync("http://qertum.test/fast?code=secret", ct)) { }
        await Assert.ThrowsAsync<TaskCanceledException>(() => client.GetAsync("http://qertum.test/no-headers", ct));
        await Assert.ThrowsAsync<TaskCanceledException>(() => client.GetAsync("http://qertum.test/no-body", ct));

        Assert.Collection(log.Lines,
            line => Assert.Matches(@"^\d\d:\d\d:\d\d\.\d{3} GET http://qertum\.test/fast: 302, headers after [\d.]+ s, complete after [\d.]+ s$", line),
            line => Assert.Matches(@"GET http://qertum\.test/no-headers: no response headers, TaskCanceledException after [\d.]+ s \(thread pool: ", line),
            line => Assert.Matches(@"GET http://qertum\.test/no-body: 200, headers after [\d.]+ s, TaskCanceledException after [\d.]+ s \(thread pool: ", line));
    }

    private sealed class Stub : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            switch (request.RequestUri!.AbsolutePath)
            {
                case "/no-headers":
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                    break;
                case "/no-body":
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new HangingContent() };
            }

            return new HttpResponseMessage(HttpStatusCode.Found);
        }
    }

    private sealed class HangingContent : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            Task.Delay(Timeout.Infinite);

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken) =>
            Task.Delay(Timeout.Infinite, cancellationToken);

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }
}
