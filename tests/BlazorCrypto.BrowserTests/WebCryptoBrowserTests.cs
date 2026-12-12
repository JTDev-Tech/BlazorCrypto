using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Playwright;

namespace BlazorCrypto.BrowserTests;

public sealed class WebCryptoBrowserTests(BrowserTestAppFixture app, ITestOutputHelper output)
{
    private sealed record TestResult(string Name, bool Passed, string? Error);

    [Fact]
    public async Task AllInBrowserTestsPass()
    {
        await using var context = await app.Browser.NewContextAsync();
        var page = await context.NewPageAsync();
        var console = new StringBuilder();
        page.Console += (_, message) => console.AppendLine(CultureInfo.InvariantCulture, $"[{message.Type}] {message.Text}");
        page.PageError += (_, error) => console.AppendLine(CultureInfo.InvariantCulture, $"[pageerror] {error}");

        await page.GotoAsync(app.BaseAddress.ToString());
        try
        {
            await page.WaitForSelectorAsync("#status[data-state=done]", new() { Timeout = 180_000, State = WaitForSelectorState.Attached });
        }
        catch (TimeoutException)
        {
            Assert.Fail($"The in-browser tests did not finish.\nBrowser console:\n{console}");
        }

        var json = await page.TextContentAsync("#results") ?? "[]";
        var results = JsonSerializer.Deserialize<List<TestResult>>(json) ?? [];

        foreach (var result in results)
        {
            output.WriteLine($"{(result.Passed ? "PASS" : "FAIL")} {result.Name}");
        }

        Assert.NotEmpty(results);
        var failures = results.Where(r => !r.Passed).ToList();
        Assert.True(
            failures.Count == 0,
            $"{failures.Count} of {results.Count} in-browser tests failed:\n\n"
                + string.Join("\n\n", failures.Select(f => $"{f.Name}\n{f.Error}"))
                + $"\n\nBrowser console:\n{console}");
    }
}
