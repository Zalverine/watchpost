using System.Diagnostics;
using Anthropic;
using Anthropic.Exceptions;
using Anthropic.Models;

namespace Watchpost;

/// <summary>Everything about reaching the Claude API: finding the key, trying it, and saying plainly what is wrong with it.</summary>
public static class Claude
{
    const string KeysPage = "https://platform.claude.com/keys/api-keys";
    public const string NoKey = $"ANTHROPIC_API_KEY is not set in this terminal. Create a key at {KeysPage}, then set it in the same window you run Watchpost from.";

    /// <summary>The key, without the quotes and spaces that copying or `set KEY="..."` can leave around it.</summary>
    static string Key => Environment.GetEnvironmentVariable("ANTHROPIC_API_KEY")?.Trim().Trim('"', '\'').Trim() ?? "";
    public static AnthropicClient? Client() => Key.Length > 0 ? new() { ApiKey = Key } : null;

    public static string Explain(Exception e, string model) => e switch
    {
        AnthropicUnauthorizedException => $"The Claude API did not accept the key{(Key.StartsWith("sk-ant-") ? "" : ", and it does not start with sk-ant-")}. Copy it again from {KeysPage}, or create a new one.",
        AnthropicNotFoundException => $"This key cannot use the model '{model}'. Check the spelling of Agents__Model, or which models your account has.",
        AnthropicEnforcedSpendLimitReachedException => "The account has reached its spending limit. Raise it in the Claude Console, or wait until it resets.",
        AnthropicRateLimitException => "The Claude API is limiting how fast this account can call it. Wait a minute and try again.",
        AnthropicApiException { StatusCode: (System.Net.HttpStatusCode)402 } => "The account has a billing problem, such as no credit left. Check billing at https://platform.claude.com.",
        Anthropic5xxException => "The Claude API is having trouble or is overloaded. Try again in a few minutes.",
        AnthropicApiException a => $"The Claude API refused the request ({(int)a.StatusCode}): {ApiMessage(a)}",
        AnthropicIOException or HttpRequestException or TaskCanceledException => "Could not reach the Claude API. Check the internet connection, and ANTHROPIC_BASE_URL if you set it.",
        _ => $"The AI gave no usable answer: {e.Message}",
    };

    static string ApiMessage(AnthropicApiException e)
    {
        try { return System.Text.Json.JsonDocument.Parse(e.ResponseBody).RootElement.GetProperty("error").GetProperty("message").GetString() ?? e.ResponseBody; }
        catch (Exception x) when (x is System.Text.Json.JsonException or KeyNotFoundException or InvalidOperationException) { return e.ResponseBody; }
    }

    /// <summary>Free: asks only whether this key can see the model. Returns what is wrong, or null.</summary>
    public static async Task<string?> Problem(AnthropicClient client, string model, CancellationToken ct = default)
    {
        try { await client.Models.Retrieve(model, cancellationToken: ct); return null; }
        catch (Exception e) when (!ct.IsCancellationRequested) { return Explain(e, model); }
    }

    /// <summary>`dotnet run -- check`: tries the key, then sends one small incident through all three agents.</summary>
    public static async Task<bool> Check(AgentOptions options, AnthropicClient? client)
    {
        if (client is null) return Say(false, NoKey);
        if (await Problem(client, options.Model) is { } problem) return Say(false, problem);
        Say(true, $"The key works and can use {options.Model}.");

        using var store = new Store(":memory:");
        var agents = new Agents(options, new Guard(new ConfigurationBuilder().Build()), store, Microsoft.Extensions.Logging.Abstractions.NullLogger<Agents>.Instance, client);
        var alert = RedTeam.Scan(null);
        var i = new Incident { Alert = alert, Severity = alert.Floor };
        await foreach (var step in agents.Handle(i))
            if (!Say(!step.FromRules, step.FromRules ? $"{step.Agent}: {agents.Problem}" : $"{step.Agent}: {step.Detail} ({step.Mode}, {step.Ms / 1000.0:0.0} s)")) return false;
        return Say(true, "Ready. Run the demo or the redteam test in this same window.");
    }

    static bool Say(bool ok, string text) { Console.WriteLine($"{(ok ? "OK    " : "FAILED")} {text}"); return ok; }
}

/// <summary>Tries the key when the app starts, so a bad one shows on the dashboard before the first incident.</summary>
public sealed class KeyCheck(Agents agents) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stop) => agents.CheckKey(stop);
}
