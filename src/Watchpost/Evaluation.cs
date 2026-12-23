namespace Watchpost;

/// <summary>`dotnet run -- eval [auth.log] [access.log]`: scores the detector on generated traffic it never trained on, or on your own logs.</summary>
public static class Evaluation
{
    public static AnomalyModel TrainDefault() =>
        AnomalyModel.Train(Detector.Windows(Parse(Scenarios.Normal(DateTime.UnixEpoch, TimeSpan.FromHours(6), new Random(1)))));

    /// <summary>Learns from your own quiet days when given a web log, and from generated traffic otherwise.</summary>
    public static AnomalyModel Train(string? webLog) => string.IsNullOrEmpty(webLog) ? TrainDefault()
        : AnomalyModel.Train(Detector.Windows(File.ReadLines(webLog).Select(l => LogParser.Parse(l, Source.Web)).OfType<LogEvent>()));

    static IEnumerable<LogEvent> Parse(IEnumerable<LogLine> lines) =>
        lines.OrderBy(l => l.Time).Select(l => LogParser.Parse(l.Text, l.Source)).OfType<LogEvent>();

    public static List<Alert> Run(Detector d, IEnumerable<LogEvent> events) => [.. events.Select(d.Add).OfType<Alert>()];

    public static void Synthetic(int runs = 50)
    {
        var model = TrainDefault();
        using var models = new ThreadLocal<AnomalyModel>(TrainDefault); // prediction engines are single-threaded
        var t = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
        Console.WriteLine($"{"Scenario",-22}{"rules only",12}{"rules + ML",12}   (caught, of {runs})");
        foreach (var name in Scenarios.Names)
        {
            int Caught(bool ml) => ParallelEnumerable.Range(0, runs).Count(i =>
            {
                var r = new Random(5000 + i);
                var attack = Scenarios.Attack(name, t.AddMinutes(20), r).ToList();
                var mixed = attack.Concat(Scenarios.Normal(t, TimeSpan.FromMinutes(20), r));
                return Run(new(ml ? models.Value : null), Parse(mixed)).Any(a => !a.Ips.All(ip => ip.StartsWith("192.0.2.")));
            });
            Console.WriteLine($"{name,-22}{Caught(false),12}{Caught(true),12}");
        }
        foreach (var (label, m) in new[] { ("rules only", (AnomalyModel?)null), ("rules + ML", model) })
            Console.WriteLine($"False alarms in 24 h of normal traffic, {label}: {Run(new(m), Parse(Scenarios.Normal(t, TimeSpan.FromHours(24), new Random(4242)))).Count}");
    }

    public static void Files(IEnumerable<(string Path, Source Source)> files)
    {
        foreach (var (path, source) in files)
        {
            var lines = File.ReadAllLines(path);
            var events = lines.Select(l => LogParser.Parse(l, source)).OfType<LogEvent>().OrderBy(e => e.Time).ToList();
            Console.WriteLine($"\n{path}: {lines.Length} lines, {events.Count} events, {events.Select(e => e.Ip).Distinct().Count()} addresses");
            foreach (var (label, m) in new[] { ("rules only", (AnomalyModel?)null), ("rules + ML", TrainDefault()) })
            {
                var alerts = Run(new(m), events);
                Console.WriteLine($"  {label}: {alerts.Count} alerts. " + string.Join(", ", alerts.GroupBy(a => a.Rule).Select(g => $"{g.Key} {g.Count()}")));
                if (m is null) continue;
                foreach (var a in alerts.Take(15)) Console.WriteLine($"    {a.Evidence[0].Time:MMM dd HH:mm}  {a.Rule,-14} {string.Join(",", a.Ips.Take(3)),-18} {a.Reason}");
            }
        }
    }
}
