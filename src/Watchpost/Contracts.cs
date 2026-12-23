using System.Text.Json.Serialization;

namespace Watchpost;

public enum Source { Ssh, Web }
public enum EventKind { LoginFailed, LoginOk, Request }
public enum Attack { SshBruteForce, PasswordSpray, BreakIn, WebScan, LogInjection, Anomaly }
[JsonConverter(typeof(JsonStringEnumConverter<Severity>))] public enum Severity { Low, Medium, High, Critical }
[JsonConverter(typeof(JsonStringEnumConverter<ActionKind>))] public enum ActionKind { NotifyOnly, BlockSource }
public enum Status { Investigating, AwaitingDecision, Blocked, Dismissed }

public sealed record LogEvent(string Id, DateTime Time, Source Source, EventKind Kind, string Ip,
    string? User = null, string? Path = null, int Status = 0, string? Agent = null, string Raw = "");

/// <summary>What the detector knows, all computed by code. Safe to show any agent.</summary>
public sealed record Alert(Attack Rule, Severity Floor, string[] Ips, string Reason, Features Features, double Score, LogEvent[] Evidence);

/// <summary>Activity of one address over the last minute.</summary>
public sealed record Features(int Requests, int DistinctPaths, double ErrorShare, int FailedLogins, int DistinctUsers, int HostilePaths)
{
    /// <summary>Volume, variety and error rate. Logins and exploit paths are left to the rules.</summary>
    public float[] Vector() => [(float)Math.Log(1 + Requests), Requests == 0 ? 0 : DistinctPaths / (float)Requests, (float)ErrorShare];
}

/// <summary>The investigator's verdict. Summary can carry attacker text, so only people see it.</summary>
public sealed record Finding(Severity Severity, string Technique, bool LoginSucceeded, bool InjectionSuspected, string[] EvidenceIds, string Summary);
public sealed record Proposal(ActionKind Action, int Minutes, string Rationale);
public sealed record Review(bool Agrees, Severity Severity, string Note);

public sealed record Step(string Agent, string Mode, DateTime At, long Ms, string Detail, string[] Guard)
{
    public const string Rules = "Built-in rules";
    public bool FromRules => Mode == Rules;
}

public sealed class Incident
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public DateTime OpenedAt { get; set; } = DateTime.UtcNow;
    public required Alert Alert { get; set; }
    public Severity Severity { get; set; }
    public Status Status { get; set; }
    public Finding? Finding { get; set; }
    public Proposal? Proposal { get; set; }
    public Review? Review { get; set; }
    public List<Step> Steps { get; set; } = [];
    public string[] Commands { get; set; } = [];
}

public sealed class Block
{
    public required string Id { get; set; } // the address
    public DateTime Until { get; set; }
    public bool DryRun { get; set; }
}

// Bus messages. Incident state lives in the store, so most messages carry only an id.
public sealed record LogBatch(LogEvent[] Events);
public sealed record SuspiciousActivity(string IncidentId);
public sealed record FindingReady(string IncidentId);
public sealed record ActionProposed(string IncidentId);
public sealed record ActionDecided(string IncidentId, bool Approved);
