using System.Security.Cryptography;
using System.Text.Json;
using System.Text;

namespace ZxAuthentication.Contract;

public sealed class ExternalAssertion
{
    // 标准字段（JWS payload 公共声明）
    public string Issuer { get; set; } = "zx-adapter";
    public string Audience { get; set; } = "zx-gateway";
    public long Expiration { get; set; } // exp (Unix)
    public long NotBefore { get; set; }  // nbf (Unix)

    // 业务字段（统一后的用户断言）
    public string Provider { get; set; } = default!;
    public string ProviderSubject { get; set; } = default!;

    public string? Name { get; set; }
    public string? Email { get; set; }
    public string? Picture { get; set; }
}
 
public sealed class BrokerAssertionResponse
{
    public string Assertion { get; set; } = default!;
}
 