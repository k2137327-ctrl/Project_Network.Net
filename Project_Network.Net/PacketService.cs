using System.Diagnostics;
using System.Globalization;
using System.Threading.Channels;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;

namespace NetDashboard;

public record Packet(double Time, string Src, string Dst, string Transport, int Size);
public record Alert(double Time, string Type, string Source, string Destination,
                    string Protocol, string Severity, string Details);

public class DashboardHub : Hub { }

public class CaptureControl
{
    private CancellationTokenSource? _run;
    public Channel<string> Requests { get; } = Channel.CreateUnbounded<string>();

    public void Start(string name) { Stop(); Requests.Writer.TryWrite(name); }
    public void Stop() => _run?.Cancel();

    public CancellationToken NewRun(CancellationToken app)
    {
        _run = CancellationTokenSource.CreateLinkedTokenSource(app);
        return _run.Token;
    }
}

public class PacketService(IHubContext<DashboardHub> hub, CaptureControl control,
                           IDbContextFactory<AppDbContext> dbFactory) : BackgroundService
{
    private readonly Dictionary<string, List<(double Time, string Port)>> _syns = new();
    private readonly Dictionary<string, string> _macs = new();   
    private readonly Dictionary<string, double> _lastAlert = new();

    protected override async Task ExecuteAsync(CancellationToken appToken)
    {
        await foreach (var name in control.Requests.Reader.ReadAllAsync(appToken))
        {
            var ct = control.NewRun(appToken);
            try { await Run(name, ct); }
            catch (OperationCanceledException) when (!appToken.IsCancellationRequested) { await Status("Stopped"); }
            catch (Exception ex) when (ex is not OperationCanceledException) { await Status("Error: " + ex.Message); }
        }
    }

    private Task Status(string text) => hub.Clients.All.SendAsync("status", text);

    private async Task Run(string name, CancellationToken ct)
    {
        const string tshark = @"D:\Wireshark\tshark.exe";
        var file = $@"D:\captures\{name}.pcap";
        if (!File.Exists(tshark)) { await Status("Not found: " + tshark); return; }
        if (!File.Exists(file)) { await Status("Not found: " + file); return; }

        _syns.Clear(); _macs.Clear(); _lastAlert.Clear();
        var psi = new ProcessStartInfo
        {
            FileName = tshark,
            Arguments = $"-r \"{file}\" -n -T fields -E separator=| " +
                "-e frame.time_epoch -e ip.src -e ip.dst -e tcp.dstport -e frame.len " +
                "-e tcp.flags.syn -e tcp.flags.ack -e ip.proto " +
                "-e arp.src.proto_ipv4 -e arp.src.hw_mac -e arp.dst.proto_ipv4",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };

        await Status("Running " + name);
        using var process = Process.Start(psi)!;
        var errors = process.StandardError.ReadToEndAsync(ct);
        try
        {
            while (await process.StandardOutput.ReadLineAsync(ct) is { } line)
            {
                var f = line.Split('|');
                if (f.Length < 11) continue;
                await Task.Delay(150, ct);

                var time = double.Parse(f[0], CultureInfo.InvariantCulture);
                var arp = f[8] != "";
                var src = arp ? f[8] : f[1] == "" ? "-" : f[1];
                var dst = arp ? f[10] : f[2] == "" ? "-" : f[2];
                var transport = arp ? "ARP" : f[7] switch { "6" => "TCP", "17" => "UDP", "1" => "ICMP", _ => "Other" };

                await hub.Clients.All.SendAsync("packet",
                    new Packet(time, src, dst, transport, int.Parse(f[4])), ct);

                if (arp) await CheckArp(time, src, f[9], dst, ct);
                else if (IsOn(f[5]) && !IsOn(f[6])) await CheckSyn(time, src, dst, f[3], ct);
            }
            await process.WaitForExitAsync(ct);
            await Status(process.ExitCode == 0 ? "Finished " + name : "tshark: " + await errors);
        }
        finally
        {
            if (!process.HasExited) process.Kill();
        }
    }

    private static bool IsOn(string v) => v == "1" || v.Equals("True", StringComparison.OrdinalIgnoreCase);

    private async Task CheckArp(double time, string ip, string mac, string dst, CancellationToken ct)
    {
        if (ip == "0.0.0.0") return;
        if (_macs.TryGetValue(ip, out var old) && old != mac)
            await Raise(new Alert(time, "ARP Spoofing", ip, dst, "ARP", "High", "One IP, two MAC addresses"), ct);
        _macs[ip] = mac;
    }

    private async Task CheckSyn(double time, string src, string dst, string port, CancellationToken ct)
    {
        if (!_syns.TryGetValue(src, out var list)) _syns[src] = list = new();
        list.Add((time, port));
        list.RemoveAll(x => time - x.Time > 10);

        var ports = list.Select(x => x.Port).Distinct().Count();
        if (ports > 20)
            await Raise(new Alert(time, "Port Scan", src, dst, "TCP", "Medium", "Over 20 ports in 10 seconds"), ct);
        else if (list.Count(x => x.Port == "22") > 10)
            await Raise(new Alert(time, "SSH Brute Force", src, dst, "TCP", "Medium", "Repeated tries on port 22"), ct);
        else if (list.Count > 100)
            await Raise(new Alert(time, "SYN Flood", src, dst, "TCP", "High", "Over 100 SYN packets in 10 seconds"), ct);
    }

    private async Task Raise(Alert a, CancellationToken ct)
    {
        var key = a.Source + a.Type;
        if (_lastAlert.TryGetValue(key, out var last) && a.Time - last < 30) return;
        _lastAlert[key] = a.Time;
        await hub.Clients.All.SendAsync("attack", a, ct);

        try
        {
            await using var db = await dbFactory.CreateDbContextAsync(ct);
            db.Alerts.Add(new AlertEntity
            {
                DetectedAt = DateTime.Now,
                Type = a.Type,
                Source = a.Source,
                Destination = a.Destination,
                Protocol = a.Protocol,
                Severity = a.Severity,
                Details = a.Details
            });
            await db.SaveChangesAsync(ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            await Status("Database error: " + ex.Message);
        }
    }
}