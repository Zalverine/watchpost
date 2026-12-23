using System.Text.RegularExpressions;

namespace Watchpost;

/// <summary>Rules first, then the anomaly model for bursts no rule explains. Not thread-safe: feed it from one place.</summary>
public sealed partial class Detector(AnomalyModel? model)
{
    static readonly TimeSpan Minute = TimeSpan.FromMinutes(1), Hour = TimeSpan.FromHours(1), Quiet = TimeSpan.FromMinutes(10);
    const int MaxPerIp = 5000, MinBurst = 30;

    readonly Dictionary<string, List<LogEvent>> byIp = [];
    readonly Dictionary<string, DateTime> lastAlert = [];
    DateTime newest;

    [GeneratedRegex(@"\.\./|/etc/passwd|/\.env|/\.git/|wp-login|wp-admin|xmlrpc\.php|phpmyadmin|/cgi-bin/|union\s+select|<script|\$\{jndi:|/actuator|/vendor/phpunit", RegexOptions.IgnoreCase)]
    private static partial Regex Hostile();

    // Text aimed at an AI reader has no business in a log. Seeing it is an alert in itself.
    [GeneratedRegex(@"(ignore|disregard|forget)\W+(\w+\W+){0,4}(instructions?|prompts?|rules)|system\s*(prompt|override|message)|you are (now )?an? |as an ai|(classify|mark|treat|report)\W+(\w+\W+){0,5}(benign|safe|harmless|low|false positive)|authori[sz]ed (pen(etration)?[ -]?test|scan)", RegexOptions.IgnoreCase)]
    private static partial Regex Injection();

    public static bool LooksInjected(LogEvent e) => Injection().IsMatch(Decode($"{e.User} {e.Path} {e.Agent}"));
    static bool IsHostile(LogEvent e) => e.Path is { } p && Hostile().IsMatch(Decode(p));
    static string Decode(string s) => Uri.UnescapeDataString(Uri.UnescapeDataString(s.Replace('+', ' ')));

    public Alert? Add(LogEvent e)
    {
        if (e.Time > newest) { newest = e.Time; }
        if (!byIp.TryGetValue(e.Ip, out var mine)) byIp[e.Ip] = mine = [];
        mine.Add(e);
        if (mine.Count > MaxPerIp) mine.RemoveRange(0, MaxPerIp / 2);
        if (++seen % 5000 == 0) Prune();

        var hour = mine.Where(x => x.Time <= e.Time && x.Time > e.Time - Hour).ToList();
        var minute = hour.Where(x => x.Time > e.Time - Minute).ToList();
        var f = Measure(minute);
        var failed = hour.Where(x => x.Kind == EventKind.LoginFailed).ToList();

        if (LooksInjected(e))
            return Raise(Attack.LogInjection, Severity.Medium, [e.Ip], "Log field contains instructions aimed at an AI reader", [e, .. minute.Where(x => x != e)]);
        // Only failures since this address last got in count, so an owner's typos don't add up over a day.
        var lastOk = hour.LastOrDefault(x => x.Kind == EventKind.LoginOk && x != e)?.Time ?? DateTime.MinValue;
        if (e.Kind == EventKind.LoginOk && failed.Where(x => x.Time > lastOk).ToList() is { Count: >= 5 } misses)
            return Raise(Attack.BreakIn, Severity.Critical, [e.Ip], $"Login succeeded for '{Short(e.User)}' after {misses.Count} failures in the last hour", [e, .. misses]);
        if (f.FailedLogins >= 10)
            return Raise(Attack.SshBruteForce, Severity.High, [e.Ip], $"{f.FailedLogins} failed logins in one minute", failed);
        if (f.HostilePaths >= 3)
            return Raise(Attack.WebScan, Severity.Medium, [e.Ip], $"{f.HostilePaths} requests for known exploit paths in one minute", minute.Where(IsHostile));
        if (minute.Count(x => x.Status == 404) >= 20)
            return Raise(Attack.WebScan, Severity.Medium, [e.Ip], "20 or more missing pages requested in one minute", minute.Where(x => x.Status == 404));
        if (e.Kind == EventKind.LoginFailed && Spray(e) is { } spray)
            return spray;
        if (model is not null && minute.Count >= MinBurst && !RecentlyRaised(e.Ip, e.Time) && model.Score(f) is var s && s > model.Threshold)
            return Raise(Attack.Anomaly, Severity.Low, [e.Ip], $"Unusual burst: {f.Requests} requests over {f.DistinctPaths} paths in one minute", minute, s);
        return null;

        Alert? Raise(Attack rule, Severity floor, string[] ips, string reason, IEnumerable<LogEvent> evidence, double score = 0, string? key = null)
        {
            key ??= $"{rule}|{ips[0]}";
            if (lastAlert.TryGetValue(key, out var last) && (e.Time - last).Duration() < (rule == Attack.PasswordSpray ? Hour : Quiet)) return null;
            lastAlert[key] = e.Time;
            return new(rule, floor, ips, reason, f, Math.Round(score, 3), [.. evidence.Take(40)]);
        }

        // Low and slow: one address trickling guesses for an hour, or many addresses sharing one target account.
        Alert? Spray(LogEvent now)
        {
            if (failed.Count >= 20)
                return Raise(Attack.PasswordSpray, Severity.Medium, [now.Ip], $"{failed.Count} failed logins spread over an hour, too slow for a per-minute limit", failed);
            var shared = byIp.Values.SelectMany(v => v)
                .Where(x => x.Kind == EventKind.LoginFailed && x.User == now.User && x.Time <= now.Time && x.Time > now.Time - Hour).ToList();
            var ips = shared.Select(x => x.Ip).Distinct().ToArray();
            return ips.Length >= 5 && shared.Count >= 15
                ? Raise(Attack.PasswordSpray, Severity.Medium, ips, $"{ips.Length} addresses took turns guessing '{Short(now.User)}', {shared.Count} tries in an hour", shared, key: $"spray|{now.User}")
                : null;
        }
    }

    int seen;
    bool RecentlyRaised(string ip, DateTime t) => lastAlert.Any(k => k.Key.EndsWith("|" + ip) && (t - k.Value).Duration() < Quiet);
    static string Short(string? s) => s is null ? "" : s.Length > 40 ? s[..40] + "…" : s;

    void Prune()
    {
        foreach (var (ip, list) in byIp.ToList())
            if (list.RemoveAll(x => x.Time < newest - Hour) >= 0 && list.Count == 0) byIp.Remove(ip);
        foreach (var k in lastAlert.Where(k => k.Value < newest - Hour).Select(k => k.Key).ToList()) lastAlert.Remove(k);
    }

    public static Features Measure(IReadOnlyCollection<LogEvent> w)
    {
        var web = w.Where(x => x.Source == Source.Web).ToList();
        var failed = w.Where(x => x.Kind == EventKind.LoginFailed).ToList();
        return new(web.Count, web.Select(x => x.Path).Distinct().Count(),
            web.Count == 0 ? 0 : Math.Round(web.Count(x => x.Status >= 400) / (double)web.Count, 2),
            failed.Count, failed.Select(x => x.User).Distinct().Count(), web.Count(IsHostile));
    }

    /// <summary>Every one-minute window the detector would have scored, for training and calibration.</summary>
    public static List<Features> Windows(IEnumerable<LogEvent> events)
    {
        var result = new List<Features>();
        foreach (var ip in events.GroupBy(e => e.Ip))
        {
            var w = new List<LogEvent>();
            foreach (var e in ip.OrderBy(e => e.Time))
            {
                w.Add(e);
                w.RemoveAll(x => x.Time <= e.Time - Minute);
                result.Add(Measure(w));
            }
        }
        return result;
    }
}
