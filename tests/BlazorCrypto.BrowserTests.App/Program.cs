using BlazorCrypto;
using BlazorCrypto.BrowserTests.App;
using Microsoft.AspNetCore.Components.WebAssembly.Hosting;

var builder = WebAssemblyHostBuilder.CreateDefault(args);
builder.RootComponents.Add<TestRunner>("#app");
builder.Services.AddWebCrypto();

await Crypto.InitializeAsync();
await builder.Build().RunAsync();
