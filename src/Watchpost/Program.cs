using MassTransit;
using OpenTelemetry.Trace;
using Watchpost;
using Watchpost.Components;

if (args is ["eval", ..])
{
    if (args.Length == 1) Evaluation.Synthetic();
    else Evaluation.Files([(args[1], Source.Ssh), .. args.Skip(2).Select(a => (a, Source.Web))]);
    return;
}

if (args is ["check" or "redteam", ..])
{
    var options = new ConfigurationBuilder().SetBasePath(AppContext.BaseDirectory).AddJsonFile("appsettings.json", true).AddEnvironmentVariables().Build().GetSection("Agents").Get<AgentOptions>() ?? new();
    var ok = args switch
    {
        ["check"] => await Claude.Check(options, Claude.Client()),
        ["redteam", "worst-case"] => await RedTeam.Run(new(), RedTeam.Gullible()) is not null,
        ["redteam"] => await Claude.Check(options, Claude.Client()) && await RedTeam.Run(options, Claude.Client()!) is not null,
        _ => false,
    };
    Environment.ExitCode = ok ? 0 : 1;
    return;
}

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseStaticWebAssets(); // so plain `dotnet run` works outside the Development environment
var (services, config) = (builder.Services, builder.Configuration);

services.AddRazorComponents().AddInteractiveServerComponents();
services.AddSingleton(_ => { Directory.CreateDirectory("data"); return new Store(config["Database"] ?? "data/watchpost.db"); });
services.AddSingleton(_ => new Detector(Evaluation.Train(config["Baseline"])));
services.AddSingleton<Guard>();
services.AddHttpClient<Notifier>(c => c.Timeout = TimeSpan.FromSeconds(10));
var agents = config.GetSection("Agents").Get<AgentOptions>() ?? new();
services.AddSingleton(agents);
services.AddSingleton<Agents>();
services.AddSingleton<Simulator>();
services.AddSingleton<Executor>(); // the dashboard asks it whether this is a dry run
services.AddHostedService(s => s.GetRequiredService<Simulator>());
services.AddHostedService<Collector>();

// The key comes only from the environment. Without one, the built-in rules answer for the agents.
if (agents.Model == RedTeam.StandIn) services.AddSingleton(RedTeam.Gullible()); // a demo of the worst case, no key needed
else if (Claude.Client() is { } claude) services.AddSingleton(claude).AddHostedService<KeyCheck>();

services.AddMassTransit(x =>
{
    x.AddConsumer<DetectorConsumer>().Endpoint(e => e.ConcurrentMessageLimit = 1); // keeps log lines in order
    x.AddConsumer<InvestigatorConsumer>();
    x.AddConsumer<ResponderConsumer>();
    x.AddConsumer<ReviewerConsumer>();
    x.AddConsumer<Executor>().Endpoint(e => e.ConcurrentMessageLimit = 1); // a double click cannot run twice
    void Common(IBusFactoryConfigurator c) => c.UseMessageRetry(r => r.Interval(2, TimeSpan.FromSeconds(2)));
    if (config["RabbitMq"] is { Length: > 0 } url) x.UsingRabbitMq((ctx, c) => { c.Host(new Uri(url)); Common(c); c.ConfigureEndpoints(ctx); });
    else x.UsingInMemory((ctx, c) => { Common(c); c.ConfigureEndpoints(ctx); });
});

services.AddOpenTelemetry().WithTracing(t =>
{
    t.AddSource("Watchpost", "MassTransit");
    if (config["OTEL_EXPORTER_OTLP_ENDPOINT"] is { Length: > 0 }) t.AddOtlpExporter();
});

var app = builder.Build();
app.UseAntiforgery();
app.MapStaticAssets();
app.MapRazorComponents<App>().AddInteractiveServerRenderMode();
app.Run();

public partial class Program;
