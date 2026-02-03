// JsBridgeWasm.cs
using ZxBase;
using Microsoft.JSInterop;
using System.Text;
using System.Text.Json; 

namespace ZxAuthentication.Presentation;

public interface IDataBridge
{
    Task<string> GetAsync(string relativeUrl);
    Task<string> PostAsync(string relativeUrl, object body);
    Task<string> PutAsync(string relativeUrl, object body);
    Task<string> DeleteAsync(string relativeUrl);

    Task<T?> GetJsonAsync<T>(string relativeUrl);
    Task<TOut?> PostJsonAsync<TIn, TOut>(string relativeUrl, TIn data);
    Task<TOut?> PutJsonAsync<TIn, TOut>(string relativeUrl, TIn data);
    Task<ApiResponse<T>> GetJsonWithHeadersAsync<T>(string relativeUrl);

}
public interface IAuthBridge : IDataBridge
{ 
}
