using Microsoft.AspNetCore.Mvc;
using NetDashboard;

namespace NetDashboard10.Controllers;

public class CaptureController(CaptureControl control) : Controller
{
    [HttpPost]
    public IActionResult Start(string file)
    {
        if (file != "normal" && file != "attack") return BadRequest();
        control.Start(file);
        return Ok();
    }

    [HttpPost]
    public IActionResult Stop()
    {
        control.Stop();
        return Ok();
    }
}