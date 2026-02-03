


namespace ZxAuthentication.Contract;
// 新建：Session 记录
public record ZxSessionRecord(
    string Sid,
    int Version,
    string UserId,
    string? Name,
    string? Email,
    DateTimeOffset IssuedAt,
    bool Revoked = false);

// 简易内存会话表（后面注册到 DI）
public interface IZxSessionStore
{
    Task UpsertAsync(ZxSessionRecord rec);
    Task<ZxSessionRecord?> FindAsync(string sid);
    Task RevokeAsync(string sid);
    Task BumpVersionAsync(string sid);
}

public sealed class InMemoryZxSessionStore : IZxSessionStore
{
    private readonly Dictionary<string, ZxSessionRecord> _db = new();
    private readonly object _lock = new();

    public Task UpsertAsync(ZxSessionRecord rec)
    {
        lock (_lock) _db[rec.Sid] = rec;
        return Task.CompletedTask;
    }
    public Task<ZxSessionRecord?> FindAsync(string sid)
    {
        ZxSessionRecord? result;
        lock (_lock)
        {
            _db.TryGetValue(sid, out var tmp);
            result = tmp; // tmp 是非可空类型，可能为 null，这里赋给可空 result
        }
        return Task.FromResult(result);
    }
    public Task RevokeAsync(string sid)
    {
        lock (_lock)
        {
            if (_db.TryGetValue(sid, out var r)) _db[sid] = r with { Revoked = true };
        }
        return Task.CompletedTask;
    }
    public Task BumpVersionAsync(string sid)
    {
        lock (_lock)
        {
            if (_db.TryGetValue(sid, out var r)) _db[sid] = r with { Version = r.Version + 1 };
        }
        return Task.CompletedTask;
    }
}
public interface IZxTicketStore
{
    Task<(string ticket, DateTimeOffset expiresAt)> IssueAsync(string sid, int ver, TimeSpan ttl);
    Task<(string sid, int ver)?> RedeemAsync(string ticket); // 兑票：一次性
}

public sealed class InMemoryZxTicketStore : IZxTicketStore
{
    private sealed record TicketItem(string Sid, int Ver, DateTimeOffset Exp, bool Used);
    private readonly Dictionary<string, TicketItem> _db = new();
    private readonly object _lock = new();

    public Task<(string ticket, DateTimeOffset expiresAt)> IssueAsync(string sid, int ver, TimeSpan ttl)
    {
        var t = Convert.ToBase64String(Guid.NewGuid().ToByteArray())
                    .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var exp = DateTimeOffset.UtcNow.Add(ttl);
        lock (_lock) _db[t] = new TicketItem(sid, ver, exp, false);
        return Task.FromResult((t, exp));
    }

    public Task<(string sid, int ver)?> RedeemAsync(string ticket)
    {
        lock (_lock)
        {
            if (!_db.TryGetValue(ticket, out var it)) return Task.FromResult<(string, int)?>(null);
            if (it.Used || it.Exp < DateTimeOffset.UtcNow) return Task.FromResult<(string, int)?>(null);
            _db[ticket] = it with { Used = true };
            return Task.FromResult<(string, int)?>((it.Sid, it.Ver));
        }
    }

}
