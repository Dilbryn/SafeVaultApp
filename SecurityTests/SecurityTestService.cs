using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace SafeVaultApp.SecurityTests;

public class SecurityTestService
{
    private readonly HttpClient _client;
    private readonly string _baseUrl;

    public SecurityTestService(IConfiguration config)
    {
        _client = new HttpClient();
        _baseUrl = config["TestBaseUrl"] ?? "http://localhost:5000";
    }

    public async Task<List<(string Payload, int Status)>> RunSqlInjectionTests()
    {
        string[] payloads =
        {
            "admin' OR '1'='1",
            "admin' --",
            "' OR 1=1 --",
            "' UNION SELECT * FROM Users --",
            "admin'; WAITFOR DELAY '00:00:05' --"
        };

        var results = new List<(string, int)>();

        foreach (var payload in payloads)
        {
            var body = JsonSerializer.Serialize(new
            {
                userName = payload,
                password = "test"
            });

            var response = await _client.PostAsync(
                $"{_baseUrl}/auth/login",
                new StringContent(body, Encoding.UTF8, "application/json")
            );

            results.Add((payload, (int)response.StatusCode));
        }

        return results;
    }

    public async Task<List<(string Payload, int Status)>> RunXssTests()
    {
        string[] payloads =
        {
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg/onload=alert('XSS')>",
            "%3Cscript%3Ealert('XSS')%3C/script%3E"
        };

        var results = new List<(string, int)>();

        foreach (var payload in payloads)
        {
            var body = JsonSerializer.Serialize(new
            {
                userName = payload,
                password = "test123"
            });

            var response = await _client.PostAsync(
                $"{_baseUrl}/auth/register",
                new StringContent(body, Encoding.UTF8, "application/json")
            );

            results.Add((payload, (int)response.StatusCode));
        }

        return results;
    }
}
