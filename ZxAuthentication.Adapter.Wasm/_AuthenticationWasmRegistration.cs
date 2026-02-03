
using Microsoft.Extensions.DependencyInjection;
using ZxAuthentication.Contract;
using ZxClientAdapter;
using ZxEnvironment;
namespace ZxAuthentication.Adapter.Wasm;


/// <summary>WASM 适配注册扩展;绑定 IRedirectBroker 的占位实现.</summary>
public static class _AuthenticationWasmRegistration
{
    /// <summary>注册 WASM 端 IRedirectBroker 占位实现;后续步骤替换为完整实现.</summary>
    public static IServiceCollection AddZxAuthenticationAdapterWasm(this IServiceCollection services)
    {
        services.AddScoped<IZxUserInfoClient>(sp => {
            var f = sp.GetRequiredService<ICorsHttpClientFactory>();
            var http = f.CreateClient(ZxConstant.ZxAuthenticationCors);
            return new ZxUserInfoClientWasm(http);
        });
        services.AddSingleton<IRedirectBroker, WasmRedirectBrokerPlaceholder>(); 

        return services;
    }
}
