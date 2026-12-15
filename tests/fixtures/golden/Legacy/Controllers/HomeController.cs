using System.Web.Mvc;

namespace Demo.Legacy.Controllers;

public class HomeController : Controller
{
    [HttpPost]
    public ActionResult Save(string name)
    {
        return Content(name);
    }
}
