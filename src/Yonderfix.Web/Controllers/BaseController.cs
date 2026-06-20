using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Yonderfix.Web.Helpers;
using Yonderfix.Web.Services;

namespace Yonderfix.Web.Controllers;

public abstract class BaseController : Controller
{
    public override async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var isAuthenticated = HttpContext.Session.IsAuthenticated();
        ViewBag.IsAuthenticated = isAuthenticated;

        // Hall Pass count powers the nav badge on every authenticated page.
        if (isAuthenticated)
        {
            var session = HttpContext.Session.GetUserSession();
            var hallPassService = HttpContext.RequestServices.GetService<HallPassService>();
            if (session != null && hallPassService != null)
            {
                try
                {
                    ViewBag.HallPassCount = await hallPassService.GetCountAsync(session.Did);
                }
                catch
                {
                    ViewBag.HallPassCount = 0;
                }
            }
        }

        await base.OnActionExecutionAsync(context, next);
    }
}
