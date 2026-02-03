using Microsoft.Extensions.DependencyInjection;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using ZxAuthentication.Presentation.UserInfoPersistence;
using ZxEnvironment;

namespace ZxAuthentication.Presentation;

public static class _AuthenticationPresentationRegistration
{
    /// <summary>
    /// 注册 IZxUserInfoPersister 及本地文件存储,并提供 HttpClient。
    /// 注意: 不修改现有 HttpClient 命名,此处直接使用默认 HttpClient,所有 URL 由 EnvParam.BuildUrl 生成绝对地址。
    /// </summary>
    public static IServiceCollection AddZxAuthenticationPresentationPersistenceWasm(this IServiceCollection services, EnvParam env)
    {


        services.AddScoped<ILocalUserInfoStore, LocalUserInfoWasmNoopStore>();

        services.AddScoped<IZxUserInfoPersister, ZxUserInfoPersister>();

        return services;
    }
    public static IServiceCollection AddZxAuthenticationPresentationPersistenceMaui(this IServiceCollection services, EnvParam env)
    {


        services.AddScoped<ILocalUserInfoStore, LocalUserInfoFileStore>();

        services.AddScoped<IZxUserInfoPersister, ZxUserInfoPersister>();

        return services;
    }

}