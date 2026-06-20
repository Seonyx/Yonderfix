using Microsoft.EntityFrameworkCore;
using Yonderfix.Web.Data;
using Yonderfix.Web.Models.DomainModels;

namespace Yonderfix.Web.Services;

public class HallPassService
{
    private readonly YonderfixDbContext _db;
    private readonly ILogger<HallPassService> _logger;

    public HallPassService(YonderfixDbContext db, ILogger<HallPassService> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <summary>Set of subject DIDs the holder has given a Hall Pass to.</summary>
    public async Task<HashSet<string>> GetHallPassedDidsAsync(string holderDid)
    {
        var dids = await _db.HallPasses
            .Where(h => h.HolderDid == holderDid)
            .Select(h => h.SubjectDid)
            .ToListAsync();
        return dids.ToHashSet();
    }

    /// <summary>All Hall Passes for the holder, most recently granted first.</summary>
    public async Task<List<HallPass>> GetHallPassesAsync(string holderDid)
    {
        return await _db.HallPasses
            .Where(h => h.HolderDid == holderDid)
            .OrderByDescending(h => h.GrantedAt)
            .ToListAsync();
    }

    /// <summary>Number of Hall Passes the holder has granted (for the nav badge).</summary>
    public async Task<int> GetCountAsync(string holderDid)
    {
        return await _db.HallPasses.CountAsync(h => h.HolderDid == holderDid);
    }

    /// <summary>
    /// Grant a Hall Pass. No-op if one already exists for this (holder, subject) pair.
    /// </summary>
    public async Task GrantAsync(string holderDid, BlueskyProfile subject)
    {
        if (string.IsNullOrEmpty(subject.Did))
            return;

        var exists = await _db.HallPasses
            .AnyAsync(h => h.HolderDid == holderDid && h.SubjectDid == subject.Did);
        if (exists)
            return;

        _db.HallPasses.Add(new HallPass
        {
            HolderDid = holderDid,
            SubjectDid = subject.Did,
            Handle = subject.Handle,
            DisplayName = subject.DisplayName,
            AvatarUrl = subject.AvatarUrl,
            GrantedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
    }

    /// <summary>Revoke a single Hall Pass.</summary>
    public async Task RevokeAsync(string holderDid, string subjectDid)
    {
        var pass = await _db.HallPasses
            .FirstOrDefaultAsync(h => h.HolderDid == holderDid && h.SubjectDid == subjectDid);
        if (pass == null)
            return;

        _db.HallPasses.Remove(pass);
        await _db.SaveChangesAsync();
    }

    /// <summary>
    /// Remove stale Hall Passes whose subject DID is in the supplied set
    /// (e.g. accounts that now follow back, or were unfollowed outside Yonderfix).
    /// </summary>
    public async Task RemoveManyAsync(string holderDid, IReadOnlyCollection<string> subjectDids)
    {
        if (subjectDids.Count == 0)
            return;

        var stale = await _db.HallPasses
            .Where(h => h.HolderDid == holderDid && subjectDids.Contains(h.SubjectDid))
            .ToListAsync();
        if (stale.Count == 0)
            return;

        _db.HallPasses.RemoveRange(stale);
        await _db.SaveChangesAsync();
        _logger.LogInformation("Cleaned up {Count} stale Hall Pass record(s) for {HolderDid}", stale.Count, holderDid);
    }
}
