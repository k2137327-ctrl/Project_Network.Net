using Microsoft.EntityFrameworkCore;
var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllersWithViews();
builder.Services.AddSignalR();
builder.Services.AddDbContextFactory<NetDashboard.AppDbContext>(o =>o.UseSqlServer(builder.Configuration.GetConnectionString("Default")));
builder.Services.AddSingleton<NetDashboard.CaptureControl>();
builder.Services.AddHostedService<NetDashboard.PacketService>();

var app = builder.Build();

app.UseStaticFiles();
app.UseRouting();

app.MapStaticAssets();
app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}")
    .WithStaticAssets();

app.MapHub<NetDashboard.DashboardHub>("/hub");

app.Run();