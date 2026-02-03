using Microsoft.Extensions.DependencyInjection; 
using System.Security.Cryptography;
using System.Text; 
using ZxAuthentication.Contract;
using ZxBase;

namespace ZxAuthentication.Core;

/// <summary>依赖注入扩展;一次性注册核心默认实现.</summary>
public static class ServiceCollectionExtensions
{
    /// <summary>注册核心实现与默认内存存储;不绑定平台适配器.</summary>
    public static IServiceCollection AddZxAuthenticationCore(this IServiceCollection services)
    {
        services.AddSingleton<IClock, SystemClock>();
        services.AddSingleton<ZxAuthentication.Contract.ITokenStore, InMemoryTokenStore>();
        services.AddSingleton<ZxAuthentication.Contract.ISessionManager, SessionManager>();
        services.AddSingleton<ZxAuthentication.Contract.ICurrentUserProvider, CurrentUserProvider>();
        services.AddSingleton<ZxAuthentication.Contract.IAuthenticationService, AuthenticationService>();
        return services;
    }
}
/// <summary>时间抽象;便于测试与一致性.</summary>
public interface IClock
{
    /// <summary>当前 UTC 时间.</summary>
    DateTimeOffset UtcNow { get; }
}
/// <summary>系统时钟实现;返回 DateTimeOffset.UtcNow.</summary>
internal sealed class SystemClock : IClock
{
    /// <summary>当前 UTC 时间.</summary>
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}
/// <summary>PKCE 工具;生成 code_verifier 与 S256 code_challenge.</summary>
internal static class PkceUtility
{
    /// <summary>生成随机 code_verifier.</summary>
    public static string CreateCodeVerifier()
    {
        var bytes = new byte[32];
        RandomNumberGenerator.Fill(bytes);
        return Base64Url(bytes);
    }

    /// <summary>根据 code_verifier 计算 S256 code_challenge.</summary>
    public static string CreateCodeChallengeS256(string codeVerifier)
    {
        using var sha256 = SHA256.Create();
        var hash = sha256.ComputeHash(Encoding.ASCII.GetBytes(codeVerifier));
        return Base64Url(hash);
    }

    /// <summary>Base64Url 编码;去除填充.</summary>
    private static string Base64Url(byte[] bytes)
    {
        var s = Convert.ToBase64String(bytes)
            .Replace("+", "-")
            .Replace("/", "_")
            .TrimEnd('=');
        return s;
    }
}
/// <summary>进程级内存令牌存储;线程安全;适合演示与单机场景.</summary>
public sealed class InMemoryTokenStore : ITokenStore
{
    private readonly SemaphoreSlim _gate = new SemaphoreSlim(1, 1);
    private AccessToken? _accessToken;
    private RefreshToken? _refreshToken;
    private ZxUserInfo? _user;
    private string? _provider;

    /// <summary>保存访问令牌·刷新令牌·用户与提供方名;原子写入.</summary>
    public async Task SaveAsync(AccessToken? accessToken, RefreshToken? refreshToken, ZxUserInfo? user, string? provider, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _accessToken = accessToken;
            _refreshToken = refreshToken;
            _user = user;
            _provider = provider;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>加载访问令牌·刷新令牌·用户与提供方名;不存在时返回空对象.</summary>
    public async Task<(AccessToken? AccessToken, RefreshToken? RefreshToken, ZxUserInfo? User, string? Provider)> LoadAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return (_accessToken, _refreshToken, _user, _provider);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>清理存储;用于登出或失效处理.</summary>
    public async Task ClearAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _accessToken = null;
            _refreshToken = null;
            _user = null;
            _provider = null;
        }
        finally
        {
            _gate.Release();
        }
    }
}
/// <summary>会话管理默认实现;负责持久化与广播会话变更.</summary>
public sealed class SessionManager : ISessionManager
{
    private readonly ITokenStore _tokenStore;
    private readonly IClock _clock;
    private readonly object _sync = new object();
    private SessionState _current;

    /// <summary>构造;初始化为哨兵会话.</summary>
    public SessionManager(ITokenStore tokenStore, IClock clock)
    {
        _tokenStore = tokenStore;
        _clock = clock;
        _current = new SessionState { User = ZxUserInfo.Sentinel(), Provider = ZxBase.ZxUserInfo.ProviderSentinel };
    }

    /// <summary>当前会话状态;只读快照.</summary>
    public SessionState Current
    {
        get { lock (_sync) { return _current; } }
    }

    /// <summary>设置登录完成状态;写入存储并广播;返回最新会话.</summary>
    public async Task<Result<SessionState>> SetSignedInAsync(AccessToken accessToken, RefreshToken refreshToken, ZxUserInfo user, string? provider, CancellationToken cancellationToken)
    {
        await _tokenStore.SaveAsync(accessToken, refreshToken, user, provider, cancellationToken).ConfigureAwait(false);
        var next = new SessionState
        {
            User = user,
            AccessToken = accessToken,
            RefreshToken = refreshToken,
            Provider = provider,
            LastRefreshedAtUtc = _clock.UtcNow
        };
        lock (_sync) { _current = next; }
        return Result<SessionState>.Ok(next);
    }

    /// <summary>设置登出状态;清理存储并广播;返回最新会话.</summary>
    public async Task<Result<SessionState>> SetSignedOutAsync(CancellationToken cancellationToken)
    {
        await _tokenStore.ClearAsync(cancellationToken).ConfigureAwait(false);
        var next = new SessionState
        {
            User = ZxUserInfo.Sentinel(),
            AccessToken = null,
            RefreshToken = null,
            Provider = ZxBase.ZxUserInfo.ProviderSentinel,
            LastRefreshedAtUtc = null
        };
        lock (_sync) { _current = next; }
        return Result<SessionState>.Ok(next);
    }

    /// <summary>更新访问令牌;写入存储并广播;返回最新会话.</summary>
    public async Task<Result<SessionState>> UpdateAccessTokenAsync(AccessToken accessToken, CancellationToken cancellationToken)
    {
        var snapshot = Current;
        await _tokenStore.SaveAsync(accessToken, snapshot.RefreshToken, snapshot.User, snapshot.Provider, cancellationToken).ConfigureAwait(false);
        var next = new SessionState
        {
            User = snapshot.User,
            AccessToken = accessToken,
            RefreshToken = snapshot.RefreshToken,
            Provider = snapshot.Provider,
            LastRefreshedAtUtc = _clock.UtcNow
        };
        lock (_sync) { _current = next; }
        return Result<SessionState>.Ok(next);
    }
}
/// <summary>当前用户提供器默认实现;与会话管理同步.</summary>
public sealed class CurrentUserProvider : ICurrentUserProvider
{
    private readonly ISessionManager _sessionManager;

    /// <summary>构造;注入会话管理器.</summary>
    public CurrentUserProvider(ISessionManager sessionManager)
    {
        _sessionManager = sessionManager;
    }

    /// <summary>当前用户快照.</summary>
    public ZxUserInfo Current => _sessionManager.Current.User;

    /// <summary>用户变更事件;由上层通过 IAuthenticationService 转发触发.</summary>
    public event Action<ZxUserInfo>? OnChanged;

    /// <summary>异步获取当前用户;便于统一调用路径.</summary>
    public Task<ZxUserInfo> GetAsync(CancellationToken cancellationToken)
    {
        return Task.FromResult(Current);
    }

    /// <summary>触发外部订阅;供核心内部调用.</summary>
    internal void RaiseChanged(ZxUserInfo user)
    {
        var handler = OnChanged;
        handler?.Invoke(user);
    }
}
