namespace Yonderfix.Web.Models.ViewModels;

public class HallPassListViewModel
{
    public List<HallPassItemViewModel> Items { get; set; } = new();
    public int CurrentPage { get; set; }
    public int TotalPages { get; set; }
    public int PageSize { get; set; }
    public int TotalCount { get; set; }
}

public class HallPassItemViewModel
{
    public string SubjectDid { get; set; } = string.Empty;
    public string Handle { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string? AvatarUrl { get; set; }
    public DateTime GrantedAt { get; set; }

    /// <summary>
    /// Live at:// follow record URI, present only if the user still follows this
    /// account. Null means the account was unfollowed outside Yonderfix, so the
    /// "Unfollow" action is not offered.
    /// </summary>
    public string? FollowUri { get; set; }

    public string DisplayLabel => string.IsNullOrEmpty(DisplayName) ? Handle : DisplayName;
}
