using Microsoft.AspNetCore.Components;
using Microsoft.JSInterop;
using ZxBase;
using ZxBase.Broadcaster;
using ZxAuthentication.Contract;
using ZxEnvironment;
using System;
using System.Threading;
using System.Threading.Tasks;
using ZxAuthentication.Presentation.UserInfoPersistence;

namespace ZxAuthentication.Presentation;


public class ZxAuthenticationFacade : IDisposable
{
    private readonly NavigationManager _nav;
    private readonly IJSRuntime _js;
    private readonly BroadcasterBase _broadcaster;
    private readonly IAuthenticationService _authenticationService;
    private readonly ICurrentUserProvider _currentUserProvider;

    // ★ 新增注入: 环境参数与用户信息客户端, 用于浏览器端清 Cookie
    private readonly EnvParam _env;
    private readonly IZxUserInfoClient _userInfoClient;
     
    private readonly IZxUserInfoPersister _userInfoPersister;
     
    private readonly Action<SessionState> _onSessionChangedHandler;

    public ZxAuthenticationUserState CurrentState { get; }

    /// <summary>构造;注入导航、JS 与契约层服务;订阅会话变更事件.</summary>
    public ZxAuthenticationFacade(
        NavigationManager nav,
        IJSRuntime js,
        BroadcasterBase broadcaster,
        IAuthenticationService authenticationService,
        ICurrentUserProvider currentUserProvider,
        EnvParam env,                          
        IZxUserInfoClient userInfoClient,      
        IZxUserInfoPersister userInfoPersister)  
    {
        _nav = nav;
        _js = js;
        _broadcaster = broadcaster;
        _authenticationService = authenticationService;
        _currentUserProvider = currentUserProvider;
        _env = env;                           
        _userInfoClient = userInfoClient;     
        _userInfoPersister = userInfoPersister;  

        CurrentState = new ZxAuthenticationUserState(_broadcaster);

        // 订阅核心层的会话事件,统一更新 UI 状态并广播
        _onSessionChangedHandler = state =>
        {
            CurrentState.SetUser(state.User);
            _broadcaster.Broadcast(BroadcasterEvents.AuthStateChanged);
             
            if (state.User != null && state.User.IsAuthenticatedEffective)
            {
                _ = _userInfoPersister.PersistAsync(state.User);
            }
        };
        _authenticationService.OnSessionChanged += _onSessionChangedHandler;
    }

    /// <summary>初始化 UI 侧用户状态;尝试通过核心层恢复会话;失败则设置哨兵用户或浏览器 Cookie 兜底.</summary>
    public async Task InitAsync()
    {
        // ① 尝试核心层恢复/静默刷新
        var result = await _authenticationService.TryRestoreAsync(CancellationToken.None).ConfigureAwait(false);
        if (result.Success && result.Value != null && result.Value.User.IsAuthenticatedEffective)
        {
            // 成功恢复时,核心已触发事件回调,无需再次广播
            return;
        }

        // ② 浏览器兜底: 使用 Cookie 调 /authentication/me, 仅限 WASM
        if (OperatingSystem.IsBrowser())
        {
            try
            {
                var dto = await _userInfoClient.GetByCookieAsync(_env, CancellationToken.None).ConfigureAwait(false);
                if (dto is not null && dto.isAuthenticated)
                {
                    var user = new ZxUserInfo
                    {
                        Id = dto.sub,
                        Name = dto.name,
                        Email = dto.email,
                        Provider = string.IsNullOrWhiteSpace(dto.provider) ? "oidc" : dto.provider,
                        IsAuthenticated = true,
                        Avatar = dto.picture
                    };
                    CurrentState.SetUser(user);
                    _broadcaster.Broadcast(BroadcasterEvents.AuthStateChanged);

                    // ★ 新增: 兜底拿到有效用户后触发持久化
                    if (user.IsAuthenticatedEffective)
                    {
                        await _userInfoPersister.PersistAsync(user).ConfigureAwait(false);
                    }
                    return;
                }
            }
            catch
            {
                // 忽略兜底失败, 走哨兵分支
            }
        }

        // ③ 兜底为哨兵用户
        CurrentState.SetUser(ZxUserInfo.Sentinel());
        _broadcaster.Broadcast(BroadcasterEvents.AuthStateChanged);
    }

    /// <summary>发起登录;由核心层决定重定向流程与平台适配;返回是否成功.</summary>
    public async Task<bool> SignInAsync(CancellationToken cancellationToken = default)
    {
        var result = await _authenticationService.SignInAsync(cancellationToken).ConfigureAwait(false);
        // 状态刷新由事件回调统一处理
        return result.Success && result.Value.IsAuthenticatedEffective;
    }

    /// <summary>获取当前用户快照;优先核心快照,其次 UI 状态;最后基于 Cookie 的兜底查询.</summary>
    public async Task<ZxUserInfo?> UserGetAsync()
    {
        // ① 核心快照
        var fromCore = _authenticationService.Current?.User;
        if (fromCore != null && !ZxUserInfo.IsSentinelProvider(fromCore.Provider))
        {
            return fromCore;
        }

        // ② UI 当前状态
        var current = CurrentState.User;
        if (current != null && !ZxUserInfo.IsSentinelProvider(current.Provider) && current.IsAuthenticated)
        {
            return current;
        }

        // ③ WASM 兜底: Cookie 获取
        if (OperatingSystem.IsBrowser())
        {
            try
            {
                var dto = await _userInfoClient.GetByCookieAsync(_env, CancellationToken.None).ConfigureAwait(false);
                if (dto is not null && dto.isAuthenticated)
                {
                    return new ZxUserInfo
                    {
                        Id = dto.sub,
                        Name = dto.name,
                        Email = dto.email,
                        Provider = string.IsNullOrWhiteSpace(dto.provider) ? "oidc" : dto.provider,
                        IsAuthenticated = true,
                        Avatar = dto.picture
                    };
                }
            }
            catch
            {
                // 忽略兜底失败
            }
        }

        // ④ 最后回退到 ICurrentUserProvider
        return await _currentUserProvider.GetAsync(CancellationToken.None).ConfigureAwait(false);
    }

    /// <summary>请求访问令牌;核心层按阈值自动刷新;返回原始令牌字符串或空.</summary>
    public async Task<string?> GetAccessTokenValueAsync(bool forceRefresh = false, CancellationToken cancellationToken = default)
    {
        var token = await _authenticationService.GetAccessTokenAsync(forceRefresh, cancellationToken).ConfigureAwait(false);
        if (!token.Success || token.Value == null || string.IsNullOrWhiteSpace(token.Value.Value))
        {
            return null;
        }
        return token.Value.Value;
    }

    /// <summary>登出;先请求网关清 Cookie, 再让核心层清本地令牌与会话;最后无条件刷新 UI.</summary>
    public async Task LogoutAsync()
    {
        try
        {
            // ① 浏览器端优先清 Cookie —— 沿用旧方式
            if (OperatingSystem.IsBrowser())
            {
                try { _ = await _userInfoClient.LogoutByCookieAsync(_env, CancellationToken.None).ConfigureAwait(false); }
                catch { /* 网络异常忽略, 继续本地清理 */ }
            }

            // ② 核心层统一吊销令牌并清本地存储
            _ = await _authenticationService.SignOutAsync(CancellationToken.None).ConfigureAwait(false);
        }
        finally
        {
            // ③ 无条件刷新 UI 到未登录态, 避免『看起来没效果』
            CurrentState.Logout();
            _broadcaster.Broadcast(BroadcasterEvents.AuthStateChanged);
        }
    }

    /// <summary>释放时取消事件订阅,避免泄漏与重复回调.</summary>
    public void Dispose()
    {
        _authenticationService.OnSessionChanged -= _onSessionChangedHandler;
    }
}
