using Microsoft.Extensions.Options;
using ZxAuthentication.Contract;

using ZxAuthentication.Core;

/// <summary>认证编排默认实现;负责登录·恢复·刷新·登出.</summary>
public sealed class AuthenticationService : IAuthenticationService
{
    private readonly ISessionManager _sessionManager;
    private readonly IIdentityProvider _identityProvider;
    private readonly IRedirectBroker _redirectBroker;
    private readonly ITokenStore _tokenStore;
    private readonly IClock _clock;
    private readonly AuthenticationOptions _options;
    private readonly CurrentUserProvider _currentUserProvider;

    private string? _pendingState;
    private string? _pendingCodeVerifier;

    /// <summary>构造;注入依赖并载入配置.</summary>
    public AuthenticationService(
        ISessionManager sessionManager,
        IIdentityProvider identityProvider,
        IRedirectBroker redirectBroker,
        ITokenStore tokenStore,
        IClock clock,
        IOptions<AuthenticationOptions> options,
        ICurrentUserProvider currentUserProvider)
    {
        _sessionManager = sessionManager;
        _identityProvider = identityProvider;
        _redirectBroker = redirectBroker;
        _tokenStore = tokenStore;
        _clock = clock;
        _options = options.Value;
        _currentUserProvider = (CurrentUserProvider)currentUserProvider;
    }

    /// <summary>获取当前会话状态;只读快照.</summary>
    public SessionState Current => _sessionManager.Current;

    /// <summary>会话变更事件;包括登录·登出·刷新.</summary>
    public event Action<SessionState>? OnSessionChanged;

    /// <summary>发起登录;采用重定向授权码流程;返回会话状态.</summary>
    public async Task<Result<SessionState>> SignInAsync(CancellationToken cancellationToken)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(_options.AuthorizationEndpoint) || string.IsNullOrWhiteSpace(_options.ClientId))
            {
                return Result<SessionState>.Fail(EAuthenticationErrorCode.ConfigurationError, "配置不完整", "缺少授权端点或客户端标识", null);
            }

            var state = Guid.NewGuid().ToString("N");
            var codeVerifier = PkceUtility.CreateCodeVerifier();
            var codeChallenge = PkceUtility.CreateCodeChallengeS256(codeVerifier);
            _pendingState = state;
            _pendingCodeVerifier = codeVerifier;

            var request = new RedirectRequest
            {
                AuthorizationEndpoint = _options.AuthorizationEndpoint,
                ClientId = _options.ClientId,
                RedirectUri = _options.CallbackUri,
                Scope = _options.Scope,
                State = state,
                CodeChallengeMethod = "S256",
                CodeChallenge = codeChallenge
            };

            var started = await _redirectBroker.StartAuthorizeRedirectAsync(request, cancellationToken).ConfigureAwait(false);
            if (!started.Success || started.Value != true)
            {
                return Result<SessionState>.Fail(EAuthenticationErrorCode.RedirectFailed, "无法启动重定向", started.Error?.Detail, started.Error?.CorrelationId);
            }

            var wait = await _redirectBroker.WaitForRedirectResultAsync(cancellationToken).ConfigureAwait(false);
            if (!wait.Success)
            {
                var code = wait.Error?.Code == EAuthenticationErrorCode.CanceledByUser ? EAuthenticationErrorCode.CanceledByUser : EAuthenticationErrorCode.RedirectFailed;
                return Result<SessionState>.Fail(code, wait.Error?.Message ?? "授权失败", wait.Error?.Detail, wait.Error?.CorrelationId);
            }

            var rr = wait.Value!;
            if (rr.CanceledByUser)
            {
                return Result<SessionState>.Fail(EAuthenticationErrorCode.CanceledByUser, "用户取消授权", null, null);
            }

            if (!string.Equals(rr.State, _pendingState, StringComparison.Ordinal))
            {
                return Result<SessionState>.Fail(EAuthenticationErrorCode.InvalidState, "状态不匹配", "可能的跨站请求伪造或会话过期", null);
            }

            if (!string.IsNullOrWhiteSpace(rr.Error))
            {
                return Result<SessionState>.Fail(EAuthenticationErrorCode.Unauthorized, "提供方返回错误", rr.ErrorDescription, null);
            }

            if (string.IsNullOrWhiteSpace(rr.AuthorizationCode) || string.IsNullOrWhiteSpace(_pendingCodeVerifier))
            {
                return Result<SessionState>.Fail(EAuthenticationErrorCode.Unexpected, "缺少授权码或校验器", null, null);
            }

            var exchange = await _identityProvider.ExchangeCodeAsync(rr.AuthorizationCode!, _pendingCodeVerifier!, cancellationToken).ConfigureAwait(false);
            if (!exchange.Success)
            {
                return Result<SessionState>.Fail(exchange.Error?.Code ?? EAuthenticationErrorCode.Unexpected, "令牌交换失败", exchange.Error?.Detail, exchange.Error?.CorrelationId);
            }

            var tuple = exchange.Value;
            var set = await _sessionManager.SetSignedInAsync(tuple.AccessToken, tuple.RefreshToken, tuple.User, tuple.User.Provider, cancellationToken).ConfigureAwait(false);
            RaiseChanged(set.Value);
            return set;
        }
        catch (OperationCanceledException)
        {
            return Result<SessionState>.Fail(EAuthenticationErrorCode.CanceledByUser, "操作已取消", null, null);
        }
        catch (Exception ex)
        {
            return Result<SessionState>.Fail(EAuthenticationErrorCode.Unexpected, "登录异常", ex.Message, null);
        }
    }

    /// <summary>尝试从存储恢复会话;必要时静默刷新;返回会话状态.</summary>
    public async Task<Result<SessionState>> TryRestoreAsync(CancellationToken cancellationToken)
    {
        try
        {
            var loaded = await _tokenStore.LoadAsync(cancellationToken).ConfigureAwait(false);
            if (loaded.User == null || loaded.AccessToken == null)
            {
                return Result<SessionState>.Ok(Current);
            }

            var set = await _sessionManager.SetSignedInAsync(loaded.AccessToken!, loaded.RefreshToken!, loaded.User!, loaded.Provider, cancellationToken).ConfigureAwait(false);

            if (loaded.AccessToken!.IsNearExpiry(_options.RefreshThresholdMinutes) && loaded.RefreshToken != null)
            {
                var refresh = await _identityProvider.RefreshAsync(loaded.RefreshToken!, cancellationToken).ConfigureAwait(false);
                if (refresh.Success)
                {
                    var upd = await _sessionManager.UpdateAccessTokenAsync(refresh.Value!, cancellationToken).ConfigureAwait(false);
                    RaiseChanged(upd.Value);
                    return upd;
                }
            }

            RaiseChanged(set.Value);
            return set;
        }
        catch (OperationCanceledException)
        {
            return Result<SessionState>.Fail(EAuthenticationErrorCode.CanceledByUser, "操作已取消", null, null);
        }
        catch (Exception ex)
        {
            return Result<SessionState>.Fail(EAuthenticationErrorCode.Unexpected, "恢复会话异常", ex.Message, null);
        }
    }

    /// <summary>获取访问令牌;按阈值或强制刷新;返回最新令牌.</summary>
    public async Task<Result<AccessToken>> GetAccessTokenAsync(bool forceRefresh, CancellationToken cancellationToken)
    {
        try
        {
            var snapshot = Current;
            if (snapshot.AccessToken == null)
            {
                return Result<AccessToken>.Fail(EAuthenticationErrorCode.Unauthorized, "尚未登录", null, null);
            }

            if (!forceRefresh && !snapshot.AccessToken.IsNearExpiry(_options.RefreshThresholdMinutes))
            {
                return Result<AccessToken>.Ok(snapshot.AccessToken);
            }

            if (snapshot.RefreshToken == null)
            {
                return Result<AccessToken>.Fail(EAuthenticationErrorCode.RefreshFailed, "缺少刷新令牌", null, null);
            }

            var refresh = await _identityProvider.RefreshAsync(snapshot.RefreshToken, cancellationToken).ConfigureAwait(false);
            if (!refresh.Success)
            {
                return Result<AccessToken>.Fail(refresh.Error?.Code ?? EAuthenticationErrorCode.RefreshFailed, "刷新失败", refresh.Error?.Detail, refresh.Error?.CorrelationId);
            }

            var upd = await _sessionManager.UpdateAccessTokenAsync(refresh.Value!, cancellationToken).ConfigureAwait(false);
            RaiseChanged(upd.Value);
            return Result<AccessToken>.Ok(upd.Value.AccessToken!);
        }
        catch (OperationCanceledException)
        {
            return Result<AccessToken>.Fail(EAuthenticationErrorCode.CanceledByUser, "操作已取消", null, null);
        }
        catch (Exception ex)
        {
            return Result<AccessToken>.Fail(EAuthenticationErrorCode.Unexpected, "获取令牌异常", ex.Message, null);
        }
    }

    /// <summary>登出并清理存储;尝试远端吊销;返回是否成功.</summary>
    public async Task<Result<bool>> SignOutAsync(CancellationToken cancellationToken)
    {
        try
        {
            var snapshot = Current;
            if (snapshot.AccessToken != null || snapshot.RefreshToken != null)
            {
                _ = await _identityProvider.RevokeAsync(snapshot.AccessToken, snapshot.RefreshToken, cancellationToken).ConfigureAwait(false);
            }

            var set = await _sessionManager.SetSignedOutAsync(cancellationToken).ConfigureAwait(false);
            RaiseChanged(set.Value);
            return Result<bool>.Ok(true);
        }
        catch (OperationCanceledException)
        {
            return Result<bool>.Fail(EAuthenticationErrorCode.CanceledByUser, "操作已取消", null, null);
        }
        catch (Exception ex)
        {
            return Result<bool>.Fail(EAuthenticationErrorCode.Unexpected, "登出异常", ex.Message, null);
        }
    }

    /// <summary>统一触发会话与用户变更事件.</summary>
    private void RaiseChanged(SessionState state)
    {
        _currentUserProvider.RaiseChanged(state.User);
        var handler = OnSessionChanged;
        handler?.Invoke(state);
    }
}