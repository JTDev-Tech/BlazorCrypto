using System.Diagnostics;
using System.Reflection;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Playwright;

[assembly: AssemblyFixture(typeof(BlazorCrypto.BrowserTests.BrowserTestAppFixture))]

namespace BlazorCrypto.BrowserTests;

/// <summary>
/// Publishes the browser test app (unless BLAZORCRYPTO_TEST_APP_DIR points at a published wwwroot),
/// serves it over HTTP on localhost (a secure context, as Web Crypto requires) and launches Chromium.
/// </summary>
public sealed class BrowserTestAppFixture : IAsyncLifetime
{
    private WebApplication? server;
    private IPlaywright? playwright;

    public Uri BaseAddress { get; private set; } = null!;

    public IBrowser Browser { get; private set; } = null!;

    public async ValueTask InitializeAsync()
    {
        var root = Environment.GetEnvironmentVariable("BLAZORCRYPTO_TEST_APP_DIR") is { Length: > 0 } dir
            ? dir
            : await PublishAppAsync();

        if (!File.Exists(Path.Combine(root, "index.html")))
        {
            throw new InvalidOperationException($"No index.html in '{root}'.");
        }

        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        server = builder.Build();
        var files = new PhysicalFileProvider(root);
        server.UseDefaultFiles(new DefaultFilesOptions { FileProvider = files });
        server.UseStaticFiles(new StaticFileOptions
        {
            FileProvider = files,
            ContentTypeProvider = new FileExtensionContentTypeProvider(),
            ServeUnknownFileTypes = true,
            DefaultContentType = "application/octet-stream",
        });
        await server.StartAsync();
        var address = server.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        BaseAddress = new Uri(address.Replace("127.0.0.1", "localhost", StringComparison.Ordinal) + "/");

        playwright = await Playwright.CreateAsync();
        var executable = Environment.GetEnvironmentVariable("PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH");
        Browser = await playwright.Chromium.LaunchAsync(new()
        {
            ExecutablePath = string.IsNullOrEmpty(executable) ? null : executable,
        });
    }

    public async ValueTask DisposeAsync()
    {
        if (Browser is not null)
        {
            await Browser.DisposeAsync();
        }

        playwright?.Dispose();
        if (server is not null)
        {
            await server.DisposeAsync();
        }
    }

    private static async Task<string> PublishAppAsync()
    {
        var repo = FindRepositoryRoot();
        var project = Path.Combine(repo, "tests", "BlazorCrypto.BrowserTests.App", "BlazorCrypto.BrowserTests.App.csproj");
        var output = Path.Combine(AppContext.BaseDirectory, "test-app");

        // This runner is built once per target framework; publish the app for the same one.
        var framework = typeof(BrowserTestAppFixture).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .Single(a => a.Key == "TargetFramework").Value!;

        // dotnet test can run both frameworks at once, and two publishes of one project would race on its restore
        // output, so publishes take turns through a lock file next to the project.
        using var publishLock = await AcquireLockAsync(Path.Combine(Path.GetDirectoryName(project)!, "obj", "publish.lock"));

        var start = new ProcessStartInfo("dotnet")
        {
            ArgumentList = { "publish", project, "-c", "Release", "-f", framework, "-o", output, "--nologo" },
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start 'dotnet publish'.");
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException($"'dotnet publish' failed ({process.ExitCode}):\n{await stdout}\n{await stderr}");
        }

        return Path.Combine(output, "wwwroot");
    }

    private static async Task<FileStream> AcquireLockAsync(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var deadline = DateTime.UtcNow.AddMinutes(10);
        while (true)
        {
            try
            {
                return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException) when (DateTime.UtcNow < deadline)
            {
                await Task.Delay(500);
            }
        }
    }

    private static string FindRepositoryRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "BlazorCrypto.slnx")))
            {
                return dir.FullName;
            }
        }

        throw new InvalidOperationException("Could not find BlazorCrypto.slnx above the test output directory.");
    }
}
