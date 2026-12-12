using BlazorCrypto;
using BlazorCrypto.Sample;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Components.WebAssembly.Hosting;

var builder = WebAssemblyHostBuilder.CreateDefault(args);
builder.RootComponents.Add<App>("#app");
builder.RootComponents.Add<HeadOutlet>("head::after");

// Registers ICrypto and ISubtleCrypto.
builder.Services.AddWebCrypto();

// Loads the JavaScript module up front so the synchronous members
// (GetRandomValues, RandomUuid) can be used straight away.
await Crypto.InitializeAsync();

await builder.Build().RunAsync();
