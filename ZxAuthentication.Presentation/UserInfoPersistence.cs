

using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ZxBase;
using ZxDto;
using ZxEnvironment;
using ZxPersistence.Router.Client;
using ZxUserBase;

namespace ZxAuthentication.Presentation.UserInfoPersistence;

/// <summary>
/// 统一的用户信息持久化接口; 负责把 ZxUserInfo 落到设备端与 Persistence 端。
/// </summary>
public interface IZxUserInfoPersister
{
    /// <summary>在登录成功或基于 Cookie 恢复后,调用此方法做幂等持久化。</summary>
    Task PersistAsync(ZxUserInfo user, CancellationToken cancellationToken = default);
}

/// <summary>
/// 设备端文件存储接口; 默认实现写入本地文件系统(JSON)。
/// </summary>
public interface ILocalUserInfoStore
{
    Task SaveAsync(ZxUserInfo user, CancellationToken cancellationToken = default);
}

public sealed class LocalUserInfoWasmNoopStore : ILocalUserInfoStore
{
    public Task SaveAsync(ZxUserInfo user, CancellationToken cancellationToken = default)
        => Task.CompletedTask;
}

public sealed class LocalUserInfoFileStore : ILocalUserInfoStore
{
    private readonly JsonSerializerOptions _json = new() { PropertyNameCaseInsensitive = true, WriteIndented = true };
    private readonly EnvParam _env;

    public LocalUserInfoFileStore(EnvParam env)
    {
        _env = env;
    }

    /// <summary>将用户信息写入本地存储; 幂等覆盖写.</summary>
    public async Task SaveAsync(ZxUserInfo user, CancellationToken cancellationToken = default)
    {
        // 计算 identity: 优先 Email, 否则使用 Id@Provider.zx
        var identity = UserIdentityHelper.ComputeIdentity(user);
        var safeName = UserIdentityHelper.NormalizeFileName(identity);

        // 目录优先使用 EnvParam 指定的设备数据目录
        var root = Path.Combine(
            _env.DatabasePaths.SQLitePathDevice,
            ZxConstant.ZxDataRoot,
            ZxConstant.UsersFolder);

        Directory.CreateDirectory(root);

        var path = Path.Combine(root, $"{safeName}.json");
        var json = JsonSerializer.Serialize(user, _json);
        await File.WriteAllTextAsync(path, json, Encoding.UTF8, cancellationToken);
    }
}
/// <summary>
/// 使用 Router/Facade 将用户信息 Upsert 到 Device/Common/Distro，不再写本地 JSON。
/// 逻辑：
/// 1) 先在『目录表 ZxUserDirectory』按 identity 幂等插入/更新（保证 DirectoryId）。
/// 2) 再在『账户表 ZxUserAccount』按 DirectoryId 幂等插入/更新。
/// </summary>

public sealed class ZxUserInfoPersister : IZxUserInfoPersister
{
    private readonly IZxUserDirectoryService _dir;   // Service：目录（Identity 唯一）
    private readonly IZxUserAccountFacade _account;  // Facade：账户（广播到 Device/Common/Distro）
    private readonly ILogger<ZxUserInfoPersister> _log;

    public ZxUserInfoPersister(
        IZxUserDirectoryService dir,
        IZxUserAccountFacade account,
        ILogger<ZxUserInfoPersister> log)
    {
        _dir = dir;
        _account = account;
        _log = log;
    }

    public async Task PersistAsync(ZxUserInfo user, CancellationToken _ = default)
    {
        if (user is null || !user.IsAuthenticatedEffective)
        {
            _log.LogInformation("Skip persist: unauthenticated/sentinel.");
            return;
        }

        var identity = UserIdentityHelper.ComputeIdentity(user);

        // ========== 1) 目录：Identity 唯一 ==========
        var directory = await _dir.GetByIdentityAsync(identity);
        if (directory is null)
        {
            var r1 = await _dir.AddAsync(new ZxUserDirectory
            {
                Identity = identity,
                Name = user.Name, 
                Avatar = user.Avatar
            });
            if (r1 != EOperationResult.IsSuccess)
            {
                _log.LogWarning("Directory add failed: {Msg}", r1.ToString());
                return;
            }

            // 再查一次拿 Id
            directory = await _dir.GetByIdentityAsync(identity);
            if (directory is null)
            {
                _log.LogWarning("Persist failed: directory still null after Add. identity={Identity}", identity);
                return;
            }
        }
        else
        {
            var needUpd =
                (directory.Name ?? "") != (user.Name ?? "") ||
                (directory.Identity ?? "") != (user.Email ?? "") ||
                (directory.Avatar ?? "") != (user.Avatar ?? "");

            if (needUpd)
            {
                directory.Name = user.Name;
                directory.Identity = user.Email;
                directory.Avatar = user.Avatar;

                var r2 = await _dir.UpdateAsync(directory);
                if (r2 != EOperationResult.IsSuccess)
                {
                    _log.LogWarning("Directory update failed: {Msg}", r2.ToString());
                    // 不中断，让账户侧尽量继续
                }
            }
        }

        // ========== 2) 账户：按 DirectoryId 一对一 ==========
        // 建议 Facade 暴露：Task<ZxUserAccount?> GetByDirectoryIdAsync(Guid directoryId)
        var account = await _account.GetByIdAsync(directory.Id);
        if (account is null)
        {
            account = new ZxUserAccount
            {
                DirectoryId = directory.Id, 
                Name = user.Name,
                Identity = user.Email,
                Avatar = user.Avatar
            };

            // 多播（Device/Common/Distro 全写入）
            var r3 = await _account.AddAsync(account);
            if (r3 !=  EOperationResult.IsSuccess)
            {
                _log.LogWarning("Account add failed: {Msg}", r3.ToString());
                return;
            }
        }
        else
        {
            var needUpd =
                (account.Name ?? "") != (user.Name ?? "") ||
                (account.Email ?? "") != (user.Email ?? "") ||
                (account.Avatar ?? "") != (user.Avatar ?? "");

            if (needUpd)
            {
                account.Name = user.Name;
                account.Identity = user.Email;
                account.Avatar = user.Avatar;

                var r4 = await _account.UpdateAsync(account);
                if (r4 != EOperationResult.IsSuccess)
                    _log.LogWarning("Account update failed: {Msg}", r4.ToString());
            }
        }

        _log.LogInformation("User persisted (broadcast). identity={Identity}, directoryId={DirId}", identity, directory.Id);
    }
}
/// <summary>
/// 计算 identity 以及本地文件名的工具类。
/// </summary>
public static class UserIdentityHelper
{
    /// <summary>
    /// 计算 identity: 优先 Email, 否则使用 Id@Provider.zx。
    /// 当 Id 或 Provider 不存在时,回退到 zero-user 以保证可落库。
    /// </summary>
    public static string ComputeIdentity(ZxUserInfo user)
    {
        if (!string.IsNullOrWhiteSpace(user.Email)) return user.Email!.Trim().ToLowerInvariant();
        var id = string.IsNullOrWhiteSpace(user.Id) ? "unknown" : user.Id.Trim().ToLowerInvariant();
        var provider = string.IsNullOrWhiteSpace(user.Provider) ? ZxUserInfo.ProviderFake : user.Provider.Trim().ToLowerInvariant();
        return $"{id}@{provider}.zx";
    }

    /// <summary>规范化 identity 为安全文件名。</summary>
    public static string NormalizeFileName(string identity)
    {
        var invalid = Path.GetInvalidFileNameChars();
        var safe = new StringBuilder(identity.Length);
        foreach (var ch in identity)
        {
            safe.Append(Array.IndexOf(invalid, ch) >= 0 ? '_' : ch);
        }
        return safe.ToString().ToLowerInvariant();
    }
}
