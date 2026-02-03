using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using ZxBase;
using ZxEnvironment;
using ZxConstraintConverger;
using ZxClientAdapter;

namespace ZxAuthentication.Presentation;

public sealed class AuthBridgeFactory : IAuthBridge
{
    private readonly IAuthBridgeHttpClientFactory _factory;
    private readonly HttpClient _http;
    private readonly string _baseUrl;

    private static readonly JsonSerializerOptions _jsonOpts = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public AuthBridgeFactory(IAuthBridgeHttpClientFactory factory, string baseUrl)
    {
        _factory = factory;
        _http = factory.CreateClient();       // 统一使用 CorsHttpClient
        _baseUrl = baseUrl.TrimEnd('/');
    }

    private string BuildUrl(string relativeUrl)
        => $"{_baseUrl}/{relativeUrl.TrimStart('/')}";

    private async Task<string> SendAsync(string method, string relativeUrl, object? body = null)
    {
        var req = _factory.CreateRequest(new HttpMethod(method), BuildUrl(relativeUrl));

        if (body is not null)
        {
            var json = JsonSerializer.Serialize(body);
            req.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }

        var resp = await _http.SendAsync(req);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadAsStringAsync();
    }

    // IDataBridge
    public Task<string> GetAsync(string relativeUrl) => SendAsync("GET", relativeUrl);
    public Task<string> PostAsync(string relativeUrl, object body) => SendAsync("POST", relativeUrl, body);
    public Task<string> PutAsync(string relativeUrl, object body) => SendAsync("PUT", relativeUrl, body);
    public Task<string> DeleteAsync(string relativeUrl) => SendAsync("DELETE", relativeUrl);

    public async Task<T?> GetJsonAsync<T>(string relativeUrl)
    {
        var json = await GetAsync(relativeUrl);
        return JsonSerializer.Deserialize<T>(json, _jsonOpts);
    }

    public async Task<TOut?> PostJsonAsync<TIn, TOut>(string relativeUrl, TIn data)
    {
        var json = await PostAsync(relativeUrl, data);
        return JsonSerializer.Deserialize<TOut>(json, _jsonOpts);
    }

    public async Task<TOut?> PutJsonAsync<TIn, TOut>(string relativeUrl, TIn data)
    {
        var json = await PutAsync(relativeUrl, data);
        return JsonSerializer.Deserialize<TOut>(json, _jsonOpts);
    }

    public async Task<ApiResponse<T>> GetJsonWithHeadersAsync<T>(string relativeUrl)
    {
        var req = _factory.CreateRequest(HttpMethod.Get, BuildUrl(relativeUrl));
        var resp = await _http.SendAsync(req);
        resp.EnsureSuccessStatusCode();

        var json = await resp.Content.ReadAsStringAsync();
        var api = JsonSerializer.Deserialize<ApiResponse<T>>(json, _jsonOpts)
                  ?? new ApiResponse<T>();

        // 可选: 合并响应头
        api.Headers = resp.Headers
            .Concat(resp.Content.Headers)
            .ToDictionary(h => h.Key, h => string.Join(",", h.Value));

        return api;
    }
}