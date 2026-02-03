 
namespace ZxAuthentication.Contract;

public sealed class AdapterOptions
{
    public string GatewayAudience { get; set; } = "zx-gateway";
    public int AssertionTtlSeconds { get; set; } = 60;
    public JwsOptions Jws { get; set; } = new();
}
