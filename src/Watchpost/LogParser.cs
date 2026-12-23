using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace Watchpost;

public static partial class LogParser
{
    const int MaxLine = 4096;

    // User names are attacker-chosen and may contain " from 1.2.3.4 port 22 ssh2". The greedy user group and the
    // end anchor make the last address win, which is the one sshd wrote. Otherwise an attacker could frame someone else.
    [GeneratedRegex(@"^(?<t>\w{3}\s+\d+ [\d:]{8}|\d{4}-\d\d-\d\dT\S+) \S+ sshd(-session)?\[\d+\]: (?<r>Failed|Accepted) (?<m>\S+) for (invalid user )?(?<u>.*) from (?<ip>\S+) port \d+( ssh2)?(: .*)?$")]
    private static partial Regex Ssh();

    [GeneratedRegex(@"^(?<ip>\S+) \S+ \S+ \[(?<t>[^\]]+)\] ""(?<req>(?:[^""\\]|\\.)*)"" (?<s>\d{3}) \S+(?: ""(?:[^""\\]|\\.)*"" ""(?<ua>(?:[^""\\]|\\.)*)"")?")]
    private static partial Regex Web();

    public static LogEvent? Parse(string line, Source source, DateTime? now = null)
    {
        if (line.Length > MaxLine) line = line[..MaxLine];
        return source == Source.Ssh ? ParseSsh(line, now ?? DateTime.Now) : ParseWeb(line);
    }

    static LogEvent? ParseSsh(string line, DateTime now)
    {
        var m = Ssh().Match(line);
        // "Failed none" is a client asking which methods exist, not a guess.
        if (!m.Success || m.Groups["m"].Value == "none" || Address(m.Groups["ip"].Value) is not { } ip) return null;
        var kind = m.Groups["r"].Value == "Failed" ? EventKind.LoginFailed : EventKind.LoginOk;
        return SyslogTime(m.Groups["t"].Value, now) is { } t
            ? new(NewId(), t, Source.Ssh, kind, ip, User: m.Groups["u"].Value, Raw: line) : null;
    }

    static LogEvent? ParseWeb(string line)
    {
        var m = Web().Match(line);
        if (!m.Success || Address(m.Groups["ip"].Value) is not { } ip) return null;
        if (!DateTimeOffset.TryParseExact(m.Groups["t"].Value, "dd/MMM/yyyy:HH:mm:ss zzz", CultureInfo.InvariantCulture, DateTimeStyles.None, out var t)) return null;
        var parts = m.Groups["req"].Value.Split(' ');
        return new(NewId(), t.UtcDateTime, Source.Web, EventKind.Request, ip,
            Path: parts.Length > 1 ? parts[1] : parts[0], Status: int.Parse(m.Groups["s"].Value), Agent: m.Groups["ua"].Value, Raw: line);
    }

    static DateTime? SyslogTime(string s, DateTime now)
    {
        if (char.IsDigit(s[0]))
            return DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, out var iso) ? iso.UtcDateTime : null;
        // Classic syslog has no year, so a "future" date is last year's.
        if (!DateTime.TryParseExact($"{now.Year} {Regex.Replace(s, @"\s+", " ")}", "yyyy MMM d HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var t)) return null;
        return (t > now.AddDays(1) ? t.AddYears(-1) : t).ToUniversalTime();
    }

    static string? Address(string s) =>
        IPAddress.TryParse(s, out var a) ? (a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a).ToString() : null;

    static string NewId() => "e" + Guid.NewGuid().ToString("N")[..10];
}
