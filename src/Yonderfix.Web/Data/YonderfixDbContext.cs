using Microsoft.EntityFrameworkCore;

namespace Yonderfix.Web.Data;

public class YonderfixDbContext : DbContext
{
    public YonderfixDbContext(DbContextOptions<YonderfixDbContext> options)
        : base(options)
    {
    }

    public DbSet<ApplicationUser> Users => Set<ApplicationUser>();
    public DbSet<HallPass> HallPasses => Set<HallPass>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<ApplicationUser>(entity =>
        {
            entity.HasIndex(u => u.BlueskyDid).IsUnique();
            entity.HasIndex(u => u.BlueskyHandle);
            // CreatedAt is assigned in code (DateTime.UtcNow) so the default works
            // across both SQL Server (dev) and MySQL (prod).
        });

        modelBuilder.Entity<HallPass>(entity =>
        {
            // One pass per (holder, subject) pair.
            entity.HasIndex(h => new { h.HolderDid, h.SubjectDid }).IsUnique();
            entity.HasIndex(h => h.HolderDid);
        });
    }
}
