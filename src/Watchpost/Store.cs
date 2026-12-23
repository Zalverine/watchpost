using System.Collections.Concurrent;
using LiteDB;

namespace Watchpost;

public sealed class Store : IDisposable
{
    readonly LiteDatabase db;
    readonly ILiteCollection<Incident> incidents;
    readonly ILiteCollection<Block> blocks;
    readonly Lock gate = new();
    readonly ConcurrentDictionary<string, DateTime> lastSeen = new();
    long events;

    public event Action? Changed;
    public long Events => Interlocked.Read(ref events);

    public Store(string path)
    {
        db = new(path) { UtcDate = true };
        incidents = db.GetCollection<Incident>();
        blocks = db.GetCollection<Block>();
        incidents.EnsureIndex(x => x.OpenedAt);
    }

    public void Saw(LogEvent[] batch)
    {
        Interlocked.Add(ref events, batch.Length);
        if (lastSeen.Count > 50_000) lastSeen.Clear();
        foreach (var e in batch) lastSeen[e.Ip] = DateTime.UtcNow;
        Changed?.Invoke();
    }
    /// <summary>When a line from any of these addresses last arrived. Null after a restart.</summary>
    public DateTime? LastSeen(string[] ips) => ips.Max(ip => lastSeen.TryGetValue(ip, out var t) ? t : (DateTime?)null);
    public void Add(Incident i) { lock (gate) incidents.Insert(i); Changed?.Invoke(); }
    public Incident? Get(string id) { lock (gate) return incidents.FindById(id); }
    public List<Incident> Latest(int n = 100) { lock (gate) return [.. incidents.Query().OrderByDescending(x => x.OpenedAt).Limit(n).ToList()]; }

    /// <summary>Atomic read-change-write. Returns false when the incident is gone or <paramref name="change"/> declines.</summary>
    public bool Update(string id, Func<Incident, bool> change)
    {
        lock (gate)
        {
            if (incidents.FindById(id) is not { } i || !change(i)) return false;
            incidents.Update(i);
        }
        Changed?.Invoke();
        return true;
    }

    public void AddBlock(Block b) { lock (gate) blocks.Upsert(b); Changed?.Invoke(); }
    public List<Block> ActiveBlocks() { var now = DateTime.UtcNow; lock (gate) return [.. blocks.Find(b => b.Until > now)]; }
    public int PastIncidents(string[] ips, string except) { lock (gate) return incidents.FindAll().Count(i => i.Id != except && i.Alert.Ips.Intersect(ips).Any()); }

    public void Dispose() => db.Dispose();
}
