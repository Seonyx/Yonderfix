using System.ComponentModel.DataAnnotations;

namespace Yonderfix.Web.Data;

/// <summary>
/// A "Hall Pass" granted by the logged-in user (HolderDid) to an account they
/// follow but who doesn't follow them back (SubjectDid). Hall-passed accounts are
/// excluded from the main non-reciprocal follows list.
/// </summary>
public class HallPass
{
    [Key]
    public int Id { get; set; }

    /// <summary>DID of the logged-in user who granted the pass.</summary>
    [Required]
    [MaxLength(200)]
    public string HolderDid { get; set; } = string.Empty;

    /// <summary>DID of the account being given a pass (stable identifier).</summary>
    [Required]
    [MaxLength(200)]
    public string SubjectDid { get; set; } = string.Empty;

    /// <summary>Subject handle at the time the pass was granted.</summary>
    [MaxLength(200)]
    public string Handle { get; set; } = string.Empty;

    /// <summary>Subject display name at the time the pass was granted.</summary>
    [MaxLength(200)]
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>Subject avatar URL at the time the pass was granted.</summary>
    [MaxLength(500)]
    public string? AvatarUrl { get; set; }

    public DateTime GrantedAt { get; set; } = DateTime.UtcNow;
}
