using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using MassTransit;

namespace Watchpost;

public static class Telemetry { public static readonly ActivitySource Source = new("Watchpost"); }

/// <summary>Follows log files like `tail -F`: survives rotation, waits for whole lines.</summary>
public sealed class Collector(IBus bus, Store store, IConfiguration config, ILogger<Collector> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stop)
    {
        // Pick up incidents a restart interrupted.
        foreach (var i in store.Latest().Where(i => i.Status == Status.Investigating)) await bus.Publish(new SuspiciousActivity(i.Id), stop);
        await Task.WhenAll(new[] { (Path: config["Logs:Ssh"], Source: Source.Ssh), (Path: config["Logs:Web"], Source: Source.Web) }
            .Where(x => !string.IsNullOrEmpty(x.Path)).Select(x => Follow(x.Path!, x.Source, stop)));
    }

    async Task Follow(string path, Source source, CancellationToken stop)
    {
        long position = File.Exists(path) ? new FileInfo(path).Length : 0;
        while (!stop.IsCancellationRequested)
        {
            try
            {
                if (File.Exists(path))
                {
                    await using var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    if (f.Length < position) position = 0; // rotated or truncated
                    var (lines, next) = ReadLines(f, position);
                    var events = lines.Select(l => LogParser.Parse(l, source)).OfType<LogEvent>().ToArray();
                    foreach (var chunk in events.Chunk(200)) await bus.Publish(new LogBatch(chunk), stop);
                    position = next;
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { log.LogWarning("Cannot read {Path}: {Reason}", path, e.Message); }
            await Task.Delay(300, stop).ContinueWith(_ => { }, CancellationToken.None);
        }
    }

    /// <summary>Complete lines from <paramref name="position"/> on, and where to continue. Reads at most 1 MB a turn.</summary>
    public static (List<string> Lines, long Next) ReadLines(Stream f, long position)
    {
        f.Position = position;
        var buffer = new byte[Math.Min(1 << 20, f.Length - position)];
        var read = f.ReadAtLeast(buffer, buffer.Length, false);
        var end = Array.LastIndexOf(buffer, (byte)'\n', Math.Max(0, read - 1)) + 1;
        if (end == 0 && read == 1 << 20) end = read; // one absurdly long line: skip past it
        return ([.. System.Text.Encoding.UTF8.GetString(buffer, 0, end).Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.TrimEnd('\r'))], position + end);
    }
}

public sealed class DetectorConsumer(Detector detector, Store store) : IConsumer<LogBatch>
{
    public async Task Consume(ConsumeContext<LogBatch> c)
    {
        List<Alert> alerts;
        lock (detector) alerts = Evaluation.Run(detector, c.Message.Events);
        store.Saw(c.Message.Events);
        foreach (var a in alerts)
        {
            var i = new Incident { Alert = a, Severity = a.Floor };
            store.Add(i); // saved before any AI runs, so a failed call can never lose an alert
            await c.Publish(new SuspiciousActivity(i.Id));
        }
    }
}

// Each agent skips work it has already done, so a redelivered message is harmless.
public sealed class InvestigatorConsumer(Agents agents, Store store) : IConsumer<SuspiciousActivity>
{
    public async Task Consume(ConsumeContext<SuspiciousActivity> c)
    {
        if (store.Get(c.Message.IncidentId) is not { } i) return;
        if (i.Finding is null)
        {
            var (finding, step) = await agents.Investigate(i, c.CancellationToken);
            store.Update(i.Id, x => { x.Finding = finding; x.Severity = finding.Severity; x.Steps.Add(step); return true; });
        }
        await c.Publish(new FindingReady(i.Id));
    }
}

public sealed class ResponderConsumer(Agents agents, Store store) : IConsumer<FindingReady>
{
    public async Task Consume(ConsumeContext<FindingReady> c)
    {
        if (store.Get(c.Message.IncidentId) is not { Finding: not null } i) return;
        if (i.Proposal is null)
        {
            var (proposal, step) = await agents.Respond(i, c.CancellationToken);
            store.Update(i.Id, x => { x.Proposal = proposal; x.Steps.Add(step); return true; });
        }
        await c.Publish(new ActionProposed(i.Id));
    }
}

public sealed class ReviewerConsumer(Agents agents, Store store, Notifier notifier) : IConsumer<ActionProposed>
{
    public async Task Consume(ConsumeContext<ActionProposed> c)
    {
        if (store.Get(c.Message.IncidentId) is not { Proposal: not null, Review: null } i) return;
        var (review, step) = await agents.Review(i, c.CancellationToken);
        store.Update(i.Id, x => { x.Review = review; x.Severity = review.Severity; x.Steps.Add(step); x.Status = Status.AwaitingDecision; return true; });
        await notifier.Send(store.Get(i.Id)!, c.CancellationToken);
    }
}

/// <summary>Posts to an ntfy topic or any webhook that takes plain text. Sends counts and addresses, never log text.</summary>
public sealed class Notifier(IConfiguration config, ILogger<Notifier> log, HttpClient http)
{
    public async Task Send(Incident i, CancellationToken ct)
    {
        if (config["Notify:Url"] is not { Length: > 0 } url || i.Severity < config.GetValue("Notify:MinSeverity", Severity.High)) return;
        try
        {
            var text = $"{i.Severity}: {i.Alert.Rule} from {(i.Alert.Ips.Length == 1 ? i.Alert.Ips[0] : $"{i.Alert.Ips.Length} addresses")}. Watchpost needs your decision.";
            (await http.PostAsync(url, new StringContent(text), ct)).EnsureSuccessStatusCode();
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException) { log.LogWarning("Could not send a notification: {Reason}", e.Message); }
    }
}

/// <summary>The only code that changes anything. It runs on a person's approval and takes its targets from the detector.</summary>
public sealed class Executor(Store store, Guard guard, IConfiguration config, ILogger<Executor> log) : IConsumer<ActionDecided>
{
    public bool DryRun => config["Executor:Mode"] != "nftables";

    public async Task Consume(ConsumeContext<ActionDecided> c)
    {
        var (id, approved) = (c.Message.IncidentId, c.Message.Approved);
        if (store.Get(id) is not { Status: Status.AwaitingDecision, Proposal: { } p } i) return;
        if (!approved || p.Action == ActionKind.NotifyOnly) { Close(Status.Dismissed, approved ? "Noted" : "Rejected", []); return; }

        var commands = new List<string>();
        foreach (var ip in guard.Targets(i.Alert))
        try
        {
            string[] args = ["add", "element", "inet", "watchpost", IPAddress.Parse(ip).AddressFamily == AddressFamily.InterNetworkV6 ? "blocked6" : "blocked4", $"{{ {ip} timeout {p.Minutes}m }}"];
            commands.Add("nft " + string.Join(' ', args));
            if (!DryRun) await Run(args, c.CancellationToken);
            store.AddBlock(new() { Id = ip, Until = DateTime.UtcNow.AddMinutes(p.Minutes), DryRun = DryRun });
        }
        catch (Exception e) when (!c.CancellationToken.IsCancellationRequested)
        {
            log.LogError(e, "Block failed for incident {Id}", id);
            // Leave the decision open so it can be tried again.
            store.Update(id, x => { x.Steps.Add(new("Firewall", "Failed", DateTime.UtcNow, 0, e.Message.Trim(), [])); return true; });
            return;
        }
        Close(Status.Blocked, DryRun ? "Approved (dry run, firewall not touched)" : "Approved and blocked", [.. commands]);

        void Close(Status s, string detail, string[] commands) => store.Update(id, x =>
        {
            x.Status = s; x.Commands = commands;
            x.Steps.Add(new("You", "Human", DateTime.UtcNow, 0, detail, []));
            return true;
        });
    }

    async Task Run(string[] args, CancellationToken ct)
    {
        using var p = Process.Start(new ProcessStartInfo("nft", args) { RedirectStandardError = true })!; // no shell involved
        var error = await p.StandardError.ReadToEndAsync(ct);
        await p.WaitForExitAsync(ct);
        if (p.ExitCode != 0) throw new InvalidOperationException($"nft failed: {error}");
    }
}

/// <summary>Demo mode: appends generated lines to the log files the collector is following. It opens no connections.</summary>
public sealed class Simulator(IConfiguration config, Store store) : BackgroundService
{
    /// <summary>Never on a real server's logs, even if someone names them and forgets to turn the demo off.</summary>
    public bool On => config.GetValue<bool>("Demo") && new[] { "Logs:Ssh", "Logs:Web" }.All(k => config[k]?.StartsWith("data/") == true);

    protected override async Task ExecuteAsync(CancellationToken stop)
    {
        while (On && !stop.IsCancellationRequested)
        {
            Write(Scenarios.Normal(DateTime.UtcNow, TimeSpan.FromSeconds(4), Random.Shared));
            // Attackers keep at it for three minutes, or until their address is blocked. In a dry run this stands in for the firewall.
            var blocked = store.ActiveBlocks().Select(b => b.Id).ToHashSet();
            foreach (var (ip, (scenario, since)) in running)
                if (blocked.Contains(ip) || DateTime.UtcNow - since > TimeSpan.FromMinutes(3)) running.TryRemove(ip, out _);
                else Write(Scenarios.Attack(scenario, DateTime.UtcNow, Random.Shared, ip).TakeLast(5));
            await Task.Delay(4000, stop).ContinueWith(_ => { }, CancellationToken.None);
        }
    }

    readonly ConcurrentDictionary<string, (string Scenario, DateTime Since)> running = new();

    public void Launch(string scenario)
    {
        if (!On) return;
        var ip = $"203.0.113.{Random.Shared.Next(1, 250)}";
        Write(Scenarios.Attack(scenario, DateTime.UtcNow, Random.Shared, ip));
        if (scenario is not ("Break-in" or "Slow password spray")) running[ip] = (scenario, DateTime.UtcNow);
    }

    readonly Lock gate = new();
    void Write(IEnumerable<LogLine> lines)
    {
        lock (gate)
            foreach (var g in lines.OrderBy(l => l.Time).GroupBy(l => l.Source))
            {
                var path = config[g.Key == Source.Ssh ? "Logs:Ssh" : "Logs:Web"]!;
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
                File.AppendAllLines(path, g.Select(l => l.Text));
            }
    }
}
