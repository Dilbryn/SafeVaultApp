using Microsoft.AspNetCore.Mvc;
using SafeVaultApp.SecurityTests;

namespace SafeVaultApp.Controllers;

[ApiController]
[Route("security-tests")]
public class SecurityTestController : ControllerBase
{
    private readonly SecurityTestService _service;

    public SecurityTestController(IConfiguration config)
    {
        _service = new SecurityTestService(config);
    }

    [HttpGet("sql-injection")]
    public async Task<IActionResult> TestSqlInjection()
    {
        var results = await _service.RunSqlInjectionTests();
        return Ok(results);
    }

    [HttpGet("xss")]
    public async Task<IActionResult> TestXss()
    {
        var results = await _service.RunXssTests();
        return Ok(results);
    }

    [HttpGet("all")]
    public async Task<IActionResult> TestAll()
    {
        var sql = await _service.RunSqlInjectionTests();
        var xss = await _service.RunXssTests();

        return Ok(new
        {
            SqlInjection = sql,
            Xss = xss
        });
    }
}
