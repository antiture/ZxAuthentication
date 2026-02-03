namespace ZxAuthentication.Adapter.Wasm;

using System.Threading;
using System.Threading.Tasks;
using ZxAuthentication.Contract;

/// <summary>WASM 占位重定向代理;不执行真实重定向,仅保证编译通过.</summary>
public sealed class WasmRedirectBrokerPlaceholder : IRedirectBroker
{
    /// <summary>发起授权重定向;占位实现返回成功以继续调用链.</summary>
    public Task<Result<bool>> StartAuthorizeRedirectAsync(RedirectRequest request, CancellationToken cancellationToken)
        => Task.FromResult(Result<bool>.Ok(true));

    /// <summary>等待回调并解析结果;占位实现返回失败以提示未实现.</summary>
    public Task<Result<RedirectResult>> WaitForRedirectResultAsync(CancellationToken cancellationToken)
        => Task.FromResult(Result<RedirectResult>.Fail(EAuthenticationErrorCode.RedirectFailed, "WASM 重定向未实现", null, null));
}
