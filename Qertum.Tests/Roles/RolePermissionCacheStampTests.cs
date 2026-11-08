using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Qertum.Services;
using Qertum.Tests.Policies;

namespace Qertum.Tests.Roles;

/// <summary>
/// Two API instances share the database and the distributed cache but have their own memory cache.
/// Without a shared stamp the second instance keeps serving a revoked grant for up to 60 seconds.
/// </summary>
public sealed class RolePermissionCacheStampTests : IDisposable
{
    // Each service a test makes gets its own memory cache (two instances stand for two hosts); disposed with the test.
    private readonly List<MemoryCache> caches = [];

    public void Dispose()
    {
        foreach (var cache in caches) cache.Dispose();
    }

    private MemoryCache NewCache()
    {
        var cache = new MemoryCache(new MemoryCacheOptions());
        caches.Add(cache);
        return cache;
    }

    private sealed class ThrowingDistributedCache : IDistributedCache
    {
        public byte[]? Get(string key) => throw new InvalidOperationException("cache down");
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => throw new InvalidOperationException("cache down");
        public void Refresh(string key) => throw new InvalidOperationException("cache down");
        public Task RefreshAsync(string key, CancellationToken token = default) => throw new InvalidOperationException("cache down");
        public void Remove(string key) => throw new InvalidOperationException("cache down");
        public Task RemoveAsync(string key, CancellationToken token = default) => throw new InvalidOperationException("cache down");
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => throw new InvalidOperationException("cache down");
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) => throw new InvalidOperationException("cache down");
    }

    private RolePermissionService Instance(PolicyTestDb scope, IDistributedCache shared) =>
        new(scope.Db, NewCache(), scope.Audit, new NullPolicyWebhookService(), shared,
            NullLogger<RolePermissionService>.Instance);

    private static IDistributedCache SharedCache() =>
        new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));

    [Fact]
    public async Task RevokeOnOneInstance_IsSeenByTheOther()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await PolicyTestDb.CreateAsync(ct);
        var shared = SharedCache();
        var writer = Instance(scope, shared);
        var reader = Instance(scope, shared);

        await writer.SetPermissionsForRoleAsync("ops", [AppPermissions.CertificatesManage], "tester", ct);
        Assert.Equal([AppPermissions.CertificatesManage], await reader.GetEffectivePermissionsAsync(["ops"], ct));

        await writer.SetPermissionsForRoleAsync("ops", [], "tester", ct);

        Assert.Empty(await reader.GetEffectivePermissionsAsync(["ops"], ct));
    }

    [Fact]
    public async Task NoOpSave_DoesNotChangeTheStamp()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await PolicyTestDb.CreateAsync(ct);
        var shared = SharedCache();
        var service = Instance(scope, shared);

        await service.SetPermissionsForRoleAsync("ops", [AppPermissions.CertificatesView], "tester", ct);
        var afterChange = await shared.GetStringAsync(RolePermissionService.VersionCacheKey, ct);

        await service.SetPermissionsForRoleAsync("ops", [AppPermissions.CertificatesView], "tester", ct);

        Assert.Equal(afterChange, await shared.GetStringAsync(RolePermissionService.VersionCacheKey, ct));
    }

    /// <summary>A shared cache that can be switched off, as when Valkey stops.</summary>
    private sealed class SwitchableCache(IDistributedCache inner) : IDistributedCache
    {
        public bool Down { get; set; }
        private void Check() { if (Down) throw new InvalidOperationException("cache down"); }
        public byte[]? Get(string key) { Check(); return inner.Get(key); }
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) { Check(); return inner.GetAsync(key, token); }
        public void Refresh(string key) { Check(); inner.Refresh(key); }
        public Task RefreshAsync(string key, CancellationToken token = default) { Check(); return inner.RefreshAsync(key, token); }
        public void Remove(string key) { Check(); inner.Remove(key); }
        public Task RemoveAsync(string key, CancellationToken token = default) { Check(); return inner.RemoveAsync(key, token); }
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) { Check(); inner.Set(key, value, options); }
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) { Check(); return inner.SetAsync(key, value, options, token); }
    }

    [Fact]
    public async Task RevokeWhileTheSharedCacheIsDown_IsSeenByTheOtherInstanceAtOnce()
    {
        // AI Scan 384: with the stamp unreadable the reader kept its cached grant for up to 60 seconds.
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await PolicyTestDb.CreateAsync(ct);
        var shared = new SwitchableCache(SharedCache());
        var writer = Instance(scope, shared);
        var reader = Instance(scope, shared);
        await writer.SetPermissionsForRoleAsync("ops", [AppPermissions.CertificatesManage], "tester", ct);
        Assert.Equal([AppPermissions.CertificatesManage], await reader.GetEffectivePermissionsAsync(["ops"], ct));

        shared.Down = true;
        await writer.SetPermissionsForRoleAsync("ops", [], "tester", ct);
        Assert.Empty(await reader.GetEffectivePermissionsAsync(["ops"], ct));

        // Back up but empty (Valkey keeps nothing across a restart): the old cached grant must stay unreachable.
        shared.Down = false;
        await shared.RemoveAsync(RolePermissionService.VersionCacheKey, ct);
        Assert.Empty(await reader.GetEffectivePermissionsAsync(["ops"], ct));
    }

    [Fact]
    public async Task UnavailableCache_StillAnswers()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await PolicyTestDb.CreateAsync(ct);
        var service = Instance(scope, new ThrowingDistributedCache());

        await service.SetPermissionsForRoleAsync("ops", [AppPermissions.CertificatesView], "tester", ct);

        Assert.Equal([AppPermissions.CertificatesView], await service.GetEffectivePermissionsAsync(["ops"], ct));
    }
}
