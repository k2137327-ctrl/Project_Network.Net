using Microsoft.EntityFrameworkCore;

namespace NetDashboard;

public class AlertEntity
{
    public int Id { get; set; }
    public DateTime DetectedAt { get; set; }
    public string Type { get; set; } = "";
    public string Source { get; set; } = "";
    public string Destination { get; set; } = "";
    public string Protocol { get; set; } = "";
    public string Severity { get; set; } = "";
    public string Details { get; set; } = "";
}

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<AlertEntity> Alerts => Set<AlertEntity>();
}