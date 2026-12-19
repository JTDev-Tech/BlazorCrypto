using System.Buffers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using BlazorCrypto.Messaging.Serialization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace BlazorCrypto.Messaging.Tests;

public sealed record Note(string Text, int Priority);

[JsonSerializable(typeof(Note))]
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
internal sealed partial class TestJson : JsonSerializerContext;

public class SerializationTests
{
    [Fact]
    public void JsonSerializer_RoundTrips()
    {
        var serializer = new JsonMessageSerializer<Note>(TestJson.Default.Note);
        var output = new ArrayBufferWriter<byte>();
        var attachments = new AttachmentCollection();
        serializer.Serialize(new Note("héllo", 2), output, attachments);

        Assert.Equal("{\"text\":\"h\\u00E9llo\",\"priority\":2}", Encoding.UTF8.GetString(output.WrittenSpan));
        Assert.Empty(attachments);
        Assert.Equal(new Note("héllo", 2), serializer.Deserialize(output.WrittenSpan, attachments));
    }

    [Fact]
    public void JsonSerializer_PassesErrorsThrough()
    {
        var serializer = new JsonMessageSerializer<Note>(TestJson.Default.Note);
        Assert.ThrowsAny<JsonException>(() => serializer.Deserialize("not json"u8, new AttachmentCollection()));
        Assert.Throws<ArgumentNullException>(() => new JsonMessageSerializer<Note>(null!));
    }

    [Fact]
    public void AddSecureMessaging_RegistersTheMessengerAndOptions()
    {
        using ServiceProvider provider = new ServiceCollection()
            .AddWebCrypto()
            .AddSecureMessaging(o => o.MaxMessageSize = 1000, p => p.MaxPinAttempts = 3)
            .BuildServiceProvider();

        Assert.IsType<SecureMessenger>(provider.GetRequiredService<ISecureMessenger>());
        Assert.Same(provider.GetRequiredService<ISecureMessenger>(), provider.GetRequiredService<ISecureMessenger>());
        Assert.Equal(1000, provider.GetRequiredService<IOptions<SecureMessagingOptions>>().Value.MaxMessageSize);
        Assert.Equal(3, provider.GetRequiredService<IOptions<Protection.IdentityProtectionOptions>>().Value.MaxPinAttempts);
    }

    [Fact]
    public void SecureMessenger_ValidatesOptions()
    {
        Assert.Throws<ArgumentException>(() => new SecureMessenger(Crypto.Default, Options.Create(new SecureMessagingOptions { MaxMessageSize = 0 })));
        Assert.Throws<ArgumentException>(() => new SecureMessenger(Crypto.Default, Options.Create(new SecureMessagingOptions { TimeProvider = null! })));
        Assert.Throws<ArgumentNullException>(() => new SecureMessenger(null!, Options.Create(new SecureMessagingOptions())));
    }
}
