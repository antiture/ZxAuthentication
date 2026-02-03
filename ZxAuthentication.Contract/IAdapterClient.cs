 
using System.Net.Http.Json;
using ZxAuthentication.Contract;

public interface IAdapterClient
{
    Task<ExternalAssertion> ExchangeAsync(string provider, string brokerCode, CancellationToken ct = default);
}

public sealed class AdapterClient : IAdapterClient
{
    private readonly HttpClient _http;
    private readonly JwsService _jws;

    public AdapterClient(HttpClient http, JwsService jws)
    {
        _http = http;
        _jws = jws;
    }

    public async Task<ExternalAssertion> ExchangeAsync(string provider, string brokerCode, CancellationToken ct = default)
    {
        var rsp = await _http.PostAsJsonAsync(
            "/externalauthentication/exchange",              // ← 改这里：不带 {provider}
            new { Code = brokerCode, Provider = provider },  // ← Body 同步带上 provider
            ct);

        rsp.EnsureSuccessStatusCode();

        var data = await rsp.Content.ReadFromJsonAsync<BrokerAssertionResponse>(cancellationToken: ct)
                   ?? throw new InvalidOperationException("Empty assertion");

        return _jws.ValidateAndRead(data.Assertion); // 仍按字符串 JWS 解析校验
    }


}