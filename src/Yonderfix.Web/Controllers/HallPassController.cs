using Microsoft.AspNetCore.Mvc;
using Yonderfix.Web.Filters;
using Yonderfix.Web.Helpers;
using Yonderfix.Web.Models.DomainModels;
using Yonderfix.Web.Models.ViewModels;
using Yonderfix.Web.Services;

namespace Yonderfix.Web.Controllers;

[AuthenticationFilter]
public class HallPassController : BaseController
{
    private readonly HallPassService _hallPassService;
    private readonly BlueskyService _blueskyService;
    private readonly SettingsService _settingsService;
    private readonly ILogger<HallPassController> _logger;

    public HallPassController(
        HallPassService hallPassService,
        BlueskyService blueskyService,
        SettingsService settingsService,
        ILogger<HallPassController> logger)
    {
        _hallPassService = hallPassService;
        _blueskyService = blueskyService;
        _settingsService = settingsService;
        _logger = logger;
    }

    [HttpGet]
    public async Task<IActionResult> Index(int page = 1)
    {
        var session = HttpContext.Session.GetUserSession()!;
        var pageSize = _settingsService.PageSize;
        if (page < 1) page = 1;

        var passes = await _hallPassService.GetHallPassesAsync(session.Did);

        // Pull live follows/followers so we can attach a current FollowUri for the
        // unfollow action and reconcile stale records.
        Dictionary<string, BlueskyProfile> followsByDid = new();
        HashSet<string> followerDids = new();
        bool liveDataAvailable = false;
        try
        {
            var followsTask = _blueskyService.GetFollowsAsync(session.Did, session.AccessJwt);
            var followerDidsTask = _blueskyService.GetFollowerDidsAsync(session.Did, session.AccessJwt);
            await Task.WhenAll(followsTask, followerDidsTask);

            followsByDid = (await followsTask)
                .GroupBy(f => f.Did)
                .ToDictionary(g => g.Key, g => g.First());
            followerDids = await followerDidsTask;
            liveDataAvailable = true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error loading live follow data for Hall Pass view ({Did})", session.Did);
            ViewBag.ErrorMessage = "Couldn't reach Bluesky to refresh statuses. Unfollow may be unavailable.";
        }

        // Clean up passes that no longer make sense: the account now follows back
        // (reciprocal) or the user no longer follows them (unfollowed elsewhere).
        if (liveDataAvailable)
        {
            var stale = passes
                .Where(p => followerDids.Contains(p.SubjectDid) || !followsByDid.ContainsKey(p.SubjectDid))
                .Select(p => p.SubjectDid)
                .ToList();

            if (stale.Count > 0)
            {
                await _hallPassService.RemoveManyAsync(session.Did, stale);
                var staleSet = stale.ToHashSet();
                passes = passes.Where(p => !staleSet.Contains(p.SubjectDid)).ToList();
            }
        }

        var items = passes.Select(p => new HallPassItemViewModel
        {
            SubjectDid = p.SubjectDid,
            Handle = p.Handle,
            DisplayName = p.DisplayName,
            AvatarUrl = p.AvatarUrl,
            GrantedAt = p.GrantedAt,
            FollowUri = followsByDid.TryGetValue(p.SubjectDid, out var f) ? f.FollowUri : null
        }).ToList();

        var totalCount = items.Count;
        var totalPages = (int)Math.Ceiling(totalCount / (double)pageSize);
        if (page > totalPages && totalPages > 0) page = totalPages;

        var paged = items
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToList();

        var model = new HallPassListViewModel
        {
            Items = paged,
            CurrentPage = page,
            TotalPages = totalPages,
            PageSize = pageSize,
            TotalCount = totalCount
        };

        return View(model);
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Grant(string subjectDid, string? handle, string? displayName, string? avatarUrl, int returnPage = 1)
    {
        var session = HttpContext.Session.GetUserSession()!;

        if (string.IsNullOrEmpty(subjectDid))
        {
            TempData["ErrorMessage"] = "Could not grant Hall Pass: missing account identifier.";
            return RedirectToAction("NotFollowingBack", "Following", new { page = returnPage });
        }

        try
        {
            await _hallPassService.GrantAsync(session.Did, new BlueskyProfile
            {
                Did = subjectDid,
                Handle = handle ?? string.Empty,
                DisplayName = displayName ?? string.Empty,
                AvatarUrl = avatarUrl
            });
            TempData["SuccessMessage"] = $"🎫 Hall Pass granted to @{handle}. They won't appear in your non-followers list.";
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error granting Hall Pass to {SubjectDid} for {HolderDid}", subjectDid, session.Did);
            TempData["ErrorMessage"] = "Failed to grant Hall Pass. Please try again.";
        }

        return RedirectToAction("NotFollowingBack", "Following", new { page = returnPage });
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Revoke(string subjectDid, int returnPage = 1)
    {
        var session = HttpContext.Session.GetUserSession()!;

        try
        {
            await _hallPassService.RevokeAsync(session.Did, subjectDid);
            TempData["SuccessMessage"] = "Hall Pass revoked. They're back in your non-followers list.";
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error revoking Hall Pass for {SubjectDid} ({HolderDid})", subjectDid, session.Did);
            TempData["ErrorMessage"] = "Failed to revoke Hall Pass. Please try again.";
        }

        return RedirectToAction("Index", new { page = returnPage });
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Unfollow(string subjectDid, string followUri, int returnPage = 1)
    {
        var session = HttpContext.Session.GetUserSession()!;

        try
        {
            await _blueskyService.UnfollowAsync(followUri, session.Did, session.AccessJwt);
            await _hallPassService.RevokeAsync(session.Did, subjectDid);
            TempData["SuccessMessage"] = "Unfollowed and removed their Hall Pass.";
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error unfollowing hall-passed {SubjectDid} ({HolderDid})", subjectDid, session.Did);
            TempData["ErrorMessage"] = "Failed to unfollow user. Please try again.";
        }

        return RedirectToAction("Index", new { page = returnPage });
    }
}
