using System.Web.Mvc;

namespace Demo.Legacy.Old;

public class UnusedController : Controller
{
    [HttpPost]
    public ActionResult Remove(int id)
    {
        return Content(id.ToString());
    }
}
