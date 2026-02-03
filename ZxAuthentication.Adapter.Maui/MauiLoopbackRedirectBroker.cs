// File: Library/ZxAuthentication.Adapter.Maui/MauiLoopbackRedirectBroker.cs
// SpaceName.ClassName
// ZxAuthentication.Adapters.Maui.MauiLoopbackRedirectBroker
 
using Microsoft.AspNetCore.WebUtilities;
using ZxAuthentication.Contract;
using ZxEnvironment;
namespace ZxAuthentication.Adapter.Maui;



/// <summary>
/// Android、iOS、macOS 使用 WebAuthenticator 的重定向代理;
/// 继续使用 zxapp://callback 作为重定向回调.
/// </summary>
public sealed class MauiLoopbackRedirectBroker : IRedirectBroker
{
    private Task<WebAuthenticatorResult>? _pending;
    private readonly EnvParam _env;

    public MauiLoopbackRedirectBroker(EnvParam env) => _env = env;

    /// <summary>发起授权重定向; 打开外部浏览器并等待回调至 zxapp://callback.</summary>
    public Task<Result<bool>> StartAuthorizeRedirectAsync(RedirectRequest request, CancellationToken cancellationToken)
    {
        try
        {
            var startUrl = BuildAuthorizeUrlAbsolute(request);
            var callback = request.RedirectUri ?? ZxConstant.ZxAppCallback;

            _pending = WebAuthenticator.AuthenticateAsync(new Uri(startUrl), new Uri(callback));
            return Task.FromResult(Result<bool>.Ok(true));
        }
        catch (Exception ex)
        {
            return Task.FromResult(Result<bool>.Fail(EAuthenticationErrorCode.RedirectFailed, "无法启动重定向", ex.Message, null));
        }
    }

    /// <summary>等待回调并解析 code、state、error.</summary>
    public async Task<Result<RedirectResult>> WaitForRedirectResultAsync(CancellationToken cancellationToken)
    {
        if (_pending is null)
            return Result<RedirectResult>.Fail(EAuthenticationErrorCode.RedirectFailed, "未发起授权", null, null);

        try
        {
            var result = await _pending.ConfigureAwait(false);
            var map = result.Properties;

            var rr = new RedirectResult
            {
                CanceledByUser = false,
                AuthorizationCode = TryGet(map, "code"),
                State = TryGet(map, "state"),
                Error = TryGet(map, "error"),
                ErrorDescription = TryGet(map, "error_description")
            };
            return Result<RedirectResult>.Ok(rr);
        }
        catch (TaskCanceledException)
        {
            return Result<RedirectResult>.Fail(EAuthenticationErrorCode.CanceledByUser, "操作已取消", null, null);
        }
        catch (OperationCanceledException)
        {
            return Result<RedirectResult>.Fail(EAuthenticationErrorCode.CanceledByUser, "操作已取消", null, null);
        }
        catch (Exception ex)
        {
            return Result<RedirectResult>.Fail(EAuthenticationErrorCode.Unexpected, "回调解析异常", ex.Message, null);
        }
    }

    /// <summary>
    /// 将相对授权端点补成绝对 URL 并附加标准参数与额外参数.
    /// 例如: "/connect/authorize" → "https://localhost:7266/connect/authorize?...".
    /// </summary>
    private string BuildAuthorizeUrlAbsolute(RedirectRequest r)
    {
        var baseHost = _env.ZxAuthenticationGatewayApiHost.TrimEnd('/');
        string absoluteAuth;

        if (!string.IsNullOrWhiteSpace(r.AuthorizationEndpoint) &&
            Uri.TryCreate(r.AuthorizationEndpoint, UriKind.Absolute, out _))
        {
            absoluteAuth = r.AuthorizationEndpoint!;
        }
        else
        {
            var path = string.IsNullOrWhiteSpace(r.AuthorizationEndpoint)
                ? ZxConstant.ConnectAuthorizePath
                : (r.AuthorizationEndpoint!.StartsWith("/") ? r.AuthorizationEndpoint : "/" + r.AuthorizationEndpoint);
            absoluteAuth = baseHost + path;
        }

        var url = QueryHelpers.AddQueryString(absoluteAuth, new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["code_challenge_method"] = r.CodeChallengeMethod ?? "S256",
            ["code_challenge"] = r.CodeChallenge,
            ["client_id"] = r.ClientId,
            ["redirect_uri"] = r.RedirectUri ?? ZxConstant.ZxAppCallback,
            ["scope"] = r.Scope,
            ["state"] = r.State
        });

        if (r.ExtraParameters is { Count: > 0 })
        {
            foreach (var kv in r.ExtraParameters)
                url = QueryHelpers.AddQueryString(url, kv.Key, kv.Value ?? string.Empty);
        }

        return url;
    }

    /// <summary>安全读取属性字典.</summary>
    private static string? TryGet(IDictionary<string, string> map, string key)
        => map.TryGetValue(key, out var v) ? v : null;
}
