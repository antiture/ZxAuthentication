 
using ZxBase;
using ZxEnvironment;

namespace ZxAuthentication.Contract;

public interface IRedirectBroker
{
    /// <summary>发起授权重定向;平台实现负责打开外部或内置浏览器并携带参数.</summary>
    Task<Result<bool>> StartAuthorizeRedirectAsync(RedirectRequest request, CancellationToken cancellationToken);

    /// <summary>等待回调并解析结果;平台实现负责监听并解析;CanceledByUser 为 true 时返回 RedirectResult.CanceledByUser.</summary>
    Task<Result<RedirectResult>> WaitForRedirectResultAsync(CancellationToken cancellationToken);
}
public interface ISessionManager
{
    /// <summary>当前会话状态;只读快照.</summary>
    SessionState Current { get; }

    /// <summary>设置登录完成状态;写入存储并广播;返回最新会话.</summary>
    Task<Result<SessionState>> SetSignedInAsync(AccessToken accessToken, RefreshToken refreshToken, ZxUserInfo user, string? provider, CancellationToken cancellationToken);

    /// <summary>设置登出状态;清理存储并广播;返回最新会话.</summary>
    Task<Result<SessionState>> SetSignedOutAsync(CancellationToken cancellationToken);

    /// <summary>更新访问令牌;写入存储并广播;返回最新会话.</summary>
    Task<Result<SessionState>> UpdateAccessTokenAsync(AccessToken accessToken, CancellationToken cancellationToken);
}
public interface IIdentityProvider
{
    /// <summary>用授权码交换令牌;返回访问令牌·刷新令牌与用户.</summary>
    Task<Result<(AccessToken AccessToken, RefreshToken RefreshToken, ZxUserInfo User)>> ExchangeCodeAsync(string authorizationCode, string codeVerifier, CancellationToken cancellationToken);

    /// <summary>用刷新令牌获取新的访问令牌;不改变刷新令牌.</summary>
    Task<Result<AccessToken>> RefreshAsync(RefreshToken refreshToken, CancellationToken cancellationToken);

    /// <summary>吊销令牌;参数允许为空以适配不同提供方策略;返回是否成功.</summary>
    Task<Result<bool>> RevokeAsync(AccessToken? accessToken, RefreshToken? refreshToken, CancellationToken cancellationToken);
}
public interface ITokenStore
{
    /// <summary>保存访问令牌·刷新令牌·用户与提供方名;原子性视为平台内实现保证.</summary>
    Task SaveAsync(AccessToken? accessToken, RefreshToken? refreshToken, ZxUserInfo? user, string? provider, CancellationToken cancellationToken);

    /// <summary>加载访问令牌·刷新令牌·用户与提供方名;不存在时返回空对象.</summary>
    Task<(AccessToken? AccessToken, RefreshToken? RefreshToken, ZxUserInfo? User, string? Provider)> LoadAsync(CancellationToken cancellationToken);

    /// <summary>清理存储;用于登出或失效处理.</summary>
    Task ClearAsync(CancellationToken cancellationToken);
}
public interface ICurrentUserProvider
{
    /// <summary>当前用户快照.</summary>
    ZxUserInfo Current { get; }

    /// <summary>用户变更事件;包括登录·登出.</summary>
    event Action<ZxUserInfo>? OnChanged;

    /// <summary>异步获取当前用户;便于统一调用路径.</summary>
    Task<ZxUserInfo> GetAsync(CancellationToken cancellationToken);
}
public interface IAuthenticationService
{
    /// <summary>获取当前会话状态;只读快照.</summary>
    SessionState Current { get; }

    /// <summary>会话变更事件;包括登录·登出·刷新.</summary>
    event Action<SessionState>? OnSessionChanged;

    /// <summary>发起登录;内部可选择重定向或静默方式;返回会话状态.</summary>
    Task<Result<SessionState>> SignInAsync(CancellationToken cancellationToken);

    /// <summary>尝试从存储恢复会话;可能触发静默刷新;返回会话状态.</summary>
    Task<Result<SessionState>> TryRestoreAsync(CancellationToken cancellationToken);

    /// <summary>获取访问令牌;必要时根据配置阈值刷新;forceRefresh 为 true 时强制刷新.</summary>
    Task<Result<AccessToken>> GetAccessTokenAsync(bool forceRefresh, CancellationToken cancellationToken);

    /// <summary>登出并清理存储;尝试远端吊销;返回是否成功.</summary>
    Task<Result<bool>> SignOutAsync(CancellationToken cancellationToken);
}
public sealed class SessionState
{
    /// <summary>当前用户;未认证时可为哨兵用户.</summary>
    public ZxUserInfo User { get; set; } = ZxUserInfo.Sentinel();

    /// <summary>访问令牌;未认证时为空.</summary>
    public AccessToken? AccessToken { get; set; }

    /// <summary>刷新令牌;未认证时为空.</summary>
    public RefreshToken? RefreshToken { get; set; }

    /// <summary>提供方名;用于显示与诊断.</summary>
    public string? Provider { get; set; }

    /// <summary>会话标识;用于日志链路.</summary>
    public string SessionId { get; set; } = Guid.NewGuid().ToString("N");

    /// <summary>最近刷新时间;UTC.</summary>
    public DateTimeOffset? LastRefreshedAtUtc { get; set; }

    /// <summary>是否有效认证;委托给用户的有效性判定.</summary>
    public bool IsAuthenticatedEffective => User?.IsAuthenticatedEffective == true && AccessToken != null;
}
public sealed class RedirectResult
{
    /// <summary>是否由用户取消;平台层应区分主动取消与异常失败.</summary>
    public bool CanceledByUser { get; set; }

    /// <summary>授权码;成功时提供;用于交换令牌.</summary>
    public string? AuthorizationCode { get; set; }

    /// <summary>回传状态;用于匹配请求.</summary>
    public string? State { get; set; }

    /// <summary>错误代码;身份提供方标准字段 error.</summary>
    public string? Error { get; set; }

    /// <summary>错误描述;身份提供方标准字段 error_description.</summary>
    public string? ErrorDescription { get; set; }
}
public sealed class RedirectRequest
{
    /// <summary>授权端点;通常来自 AuthenticationOptions.AuthorizationEndpoint.</summary>
    public string? AuthorizationEndpoint { get; set; }

    /// <summary>客户端标识;通常来自 AuthenticationOptions.ClientId.</summary>
    public string? ClientId { get; set; }

    /// <summary>回调地址;通常来自 AuthenticationOptions.CallbackUri.</summary>
    public string? RedirectUri { get; set; }

    /// <summary>请求范围;空格分隔的串.</summary>
    public string? Scope { get; set; }

    /// <summary>状态参数;用于防止跨站请求伪造与回调匹配.</summary>
    public string? State { get; set; }

    /// <summary>质询方法;如 S256;与 CodeChallenge 配对.</summary>
    public string? CodeChallengeMethod { get; set; }

    /// <summary>质询值;与授权码交换阶段校验.</summary>
    public string? CodeChallenge { get; set; }

    /// <summary>可选的额外参数;平台适配器按键值对附加.</summary>
    public System.Collections.Generic.Dictionary<string, string> ExtraParameters { get; set; } = new();
}
public sealed class AuthenticationOptions
{
    /// <summary>身份提供方授权端点;用于重定向授权.</summary>
    public string? AuthorizationEndpoint { get; set; }

    /// <summary>身份提供方令牌端点;用于交换与刷新.</summary>
    public string? TokenEndpoint { get; set; }
    public string? UserInfoEndpoint { get; set; }     // ★ 新增
    /// <summary>登出端点;用于远端会话终结.</summary>
    public string? LogoutEndpoint { get; set; }

    /// <summary>客户端标识;由身份提供方分配.</summary>
    public string? ClientId { get; set; }

    /// <summary>可选客户端密钥;公共客户端可为空.</summary>
    public string? ClientSecret { get; set; }

    /// <summary>回调地址;平台具体实现决定实际承载与监听.</summary>
    public string CallbackUri { get; set; } = ZxConstant.ZxAppCallback;

    /// <summary>范围字符串;以空格分隔;例如 openid profile email.</summary>
    public string? Scope { get; set; }

    /// <summary>受众或资源标识;可选.</summary>
    public string? Audience { get; set; }

    /// <summary>刷新阈值分钟数;小于等于该阈值触发刷新.</summary>
    public int RefreshThresholdMinutes { get; set; } = 5;

    /// <summary>命名的网关 HttpClient 名称;用于适配器请求.</summary>
    public string GatewayHttpClientName { get; set; } = ZxConstant.ZxAuthenticationGatewayHttpClient;
}
public sealed class RefreshToken
{
    /// <summary>原始令牌字符串.</summary>
    public string? Value { get; set; }

    /// <summary>可选到期时间;某些提供方刷新令牌不设显式到期.</summary>
    public DateTimeOffset? ExpiresAtUtc { get; set; }
}
public sealed class AccessToken
{
    /// <summary>原始令牌字符串.</summary>
    public string? Value { get; set; }

    /// <summary>到期时间;UTC.</summary>
    public DateTimeOffset ExpiresAtUtc { get; set; }

    /// <summary>令牌类型;通常为 Bearer.</summary>
    public string TokenType { get; set; } = ZxConstant.BearerTokenType;

    /// <summary>作用域串;使用空格分隔;与服务端对齐.</summary>
    public string? Scope { get; set; }

    /// <summary>可选的标识令牌;部分身份提供方返回.</summary>
    public string? IdToken { get; set; }

    /// <summary>判断是否临近过期;由调用方提供阈值分钟数.</summary>
    public bool IsNearExpiry(int thresholdMinutesUtc)
    {
        var now = DateTimeOffset.UtcNow;
        var threshold = TimeSpan.FromMinutes(thresholdMinutesUtc < 0 ? 0 : thresholdMinutesUtc);
        return ExpiresAtUtc <= now.Add(threshold);
    }
}
public sealed class Result<T>
{
    /// <summary>是否成功.</summary>
    public bool Success { get; private set; }

    /// <summary>成功时的值;失败时为默认值.</summary>
    public T? Value { get; private set; }

    /// <summary>错误描述;成功时可为空.</summary>
    public ErrorDescriptor? Error { get; private set; }

    /// <summary>创建成功结果.</summary>
    public static Result<T> Ok(T value)
        => new Result<T> { Success = true, Value = value, Error = null };

    /// <summary>创建失败结果;提供错误码与消息.</summary>
    public static Result<T> Fail(EAuthenticationErrorCode code, string? message = null, string? detail = null, string? correlationId = null)
        => new Result<T>
        {
            Success = false,
            Value = default,
            Error = new ErrorDescriptor { Code = code, Message = message, Detail = detail, CorrelationId = correlationId }
        };
}
public sealed class ErrorDescriptor
{
    /// <summary>错误码.</summary>
    public EAuthenticationErrorCode Code { get; set; } = EAuthenticationErrorCode.None;

    /// <summary>面向用户的短消息;非技术细节.</summary>
    public string? Message { get; set; }

    /// <summary>技术详情;可为空;用于诊断.</summary>
    public string? Detail { get; set; }

    /// <summary>可选的关联标识;如 CorrelationId 或 __ZxTraceId.</summary>
    public string? CorrelationId { get; set; }
}
public enum EAuthenticationErrorCode
{
    None = 0,
    NetworkError = 1,
    Unauthorized = 2,
    Forbidden = 3,
    InvalidState = 4,
    TokenExpired = 5,
    TokenInvalid = 6,
    RefreshFailed = 7,
    CanceledByUser = 8,
    RedirectFailed = 9,
    ProviderUnavailable = 10,
    ConfigurationError = 11,
    Unexpected = 12
}