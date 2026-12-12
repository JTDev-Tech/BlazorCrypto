using System.Text.Json.Serialization;

namespace BlazorCrypto.BrowserTests.App;

public sealed record TestResult(string Name, bool Passed, string? Error);

[JsonSerializable(typeof(List<TestResult>))]
internal sealed partial class ResultJsonContext : JsonSerializerContext;
