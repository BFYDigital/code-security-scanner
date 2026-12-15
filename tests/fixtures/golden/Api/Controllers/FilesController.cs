using System.IO;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Demo.Api.Controllers;

[ApiController]
[Route("api/files")]
public class FilesController : ControllerBase
{
    [HttpPost("upload")]
    public IActionResult Upload(IFormFile file)
    {
        var target = Path.Combine("uploads", file.FileName);
        using var stream = new FileStream(target, FileMode.Create);
        file.CopyTo(stream);
        return Ok();
    }

    [HttpGet]
    public IActionResult Get(string apiKey)
    {
        return Ok(apiKey.Length);
    }
}
