using BlazorCrypto;
using BlazorCrypto.Messaging;
using BlazorCrypto.Sample;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Components.WebAssembly.Hosting;

var builder = WebAssemblyHostBuilder.CreateDefault(args);
builder.RootComponents.Add<App>("#app");
builder.RootComponents.Add<HeadOutlet>("head::after");

// Registers ICrypto and ISubtleCrypto.
builder.Services.AddWebCrypto();

// Registers ISecureMessenger, and IIdentityProtector with its IndexedDB device key store.
builder.Services.AddSecureMessaging();

// Loads the JavaScript module up front so the synchronous members
// (GetRandomValues, RandomUuid) can be used straight away.
await Crypto.InitializeAsync();

await builder.Build().RunAsync();
