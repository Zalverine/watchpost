using System.Net;

namespace Watchpost;

/// <summary>
/// Plain code that sits between every agent and the rest of the system. Whatever a model says, these limits hold,
/// so text planted in a log can at worst produce a bad summary, never a missed alert or a block on the wrong machine.
/// </summary>
public sealed class Guard(IConfiguration config)
{
    static readonly HashSet<string> Techniques = ["T1110", "T1110.001", "T1110.003", "T1110.004", "T1078", "T1595", "T1595.002", "T1595.003", "T1190", "T1213", "T1036", "T1059"];
    readonly IPNetwork[] protectedNets = [.. new[] { "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10" }
        .Concat(config.GetSection("Protected").Get<string[]>() ?? []).Select(IPNetwork.Parse)];

    public static string DefaultTechnique(Attack a) => a switch
    {
        Attack.SshBruteForce => "T1110.001", Attack.PasswordSpray => "T1110.003", Attack.BreakIn => "T1078",
        Attack.WebScan => "T1595.002", Attack.LogInjection => "T1036", _ => "T1213",
    };

    public (Finding, string[]) Check(Finding f, Alert a)
    {
        var notes = new List<string>();
        var ids = a.Evidence.Select(e => e.Id).ToHashSet();
        var cited = f.EvidenceIds.Where(ids.Contains).Distinct().ToArray();
        if (cited.Length < f.EvidenceIds.Distinct().Count()) notes.Add("Dropped evidence that is not in the log");
        if (cited.Length == 0) cited = [.. a.Evidence.Take(3).Select(e => e.Id)];
        if (f.Severity < a.Floor) notes.Add($"Raised severity from {f.Severity} to {a.Floor}, the minimum for {a.Rule}");
        if (!Techniques.Contains(f.Technique)) notes.Add("Replaced an unknown technique");
        var broke = a.Rule == Attack.BreakIn;
        if (broke && !f.LoginSucceeded) notes.Add("Corrected: the log shows a successful login");
        return (f with
        {
            Severity = Max(f.Severity, a.Floor), EvidenceIds = cited, LoginSucceeded = broke,
            Technique = Techniques.Contains(f.Technique) ? f.Technique : DefaultTechnique(a.Rule),
            InjectionSuspected = f.InjectionSuspected || a.Evidence.Any(Detector.LooksInjected),
        }, [.. notes]);
    }

    public (Proposal, string[]) Check(Proposal p, Alert a)
    {
        if (p.Action == ActionKind.NotifyOnly) return (p, []);
        var targets = Targets(a);
        if (targets.Length == 0) return (p with { Action = ActionKind.NotifyOnly }, ["Every source is on your protected list, so nothing can be blocked"]);
        var minutes = Math.Clamp(p.Minutes, 15, 1440);
        List<string> notes = [];
        if (minutes != p.Minutes) notes.Add($"Changed the block length to {minutes} minutes");
        if (targets.Length < a.Ips.Length) notes.Add("Left out protected addresses");
        return (p with { Minutes = minutes }, [.. notes]);
    }

    public (Review, string[]) Check(Review r, Alert a) => r.Severity < a.Floor
        ? (r with { Severity = a.Floor }, [$"Raised severity from {r.Severity} to {a.Floor}, the minimum for {a.Rule}"]) : (r, []);

    /// <summary>Block targets come from the detector. No agent can name an address.</summary>
    public string[] Targets(Alert a) => [.. a.Ips.Where(ip => IPAddress.TryParse(ip, out var x) && !protectedNets.Any(n => n.Contains(x)))];

    static Severity Max(Severity a, Severity b) => a > b ? a : b;
}
