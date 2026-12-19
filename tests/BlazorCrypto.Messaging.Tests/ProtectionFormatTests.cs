using System.Buffers.Binary;
using BlazorCrypto.Messaging.Protection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace BlazorCrypto.Messaging.Tests;

public class ProtectionFormatTests
{
    private static readonly Guid DeviceKeyId = new("00112233-4455-6677-8899-aabbccddeeff");

    private static WrappedKey Wrapped(int seed) => new(TestIdentities.Sequence(seed, 12), TestIdentities.Sequence(seed + 50, 64));

    private static PinProtectedIdentity Pin(int iterations = 600_000) =>
        new(TestIdentities.A, DeviceKeyId, iterations, TestIdentities.Sequence(1, 16), TestIdentities.Sequence(30, 12),
            [.. Wrapped(100).ToBytes(), .. Wrapped(150).ToBytes(), .. new byte[16]]);

    private static PasswordProtectedIdentity Password(int iterations = 600_000) =>
        new(TestIdentities.A, iterations, TestIdentities.Sequence(1, 16), Wrapped(100), Wrapped(150));

    [Fact]
    public void PinBlob_LayoutMatchesTheDesign()
    {
        byte[] bytes = Pin().ToBytes();
        Assert.Equal([0x01, 0x01, 0x00, 66], bytes[..4]);
        Assert.Equal(TestIdentities.A.ToBytes(), bytes[4..70]);
        Assert.Equal("00112233445566778899aabbccddeeff", Convert.ToHexStringLower(bytes.AsSpan(70, 16)));
        Assert.Equal(600_000, BinaryPrimitives.ReadInt32BigEndian(bytes.AsSpan(86, 4)));
        Assert.Equal(TestIdentities.Sequence(1, 16), bytes[90..106]);
        Assert.Equal(TestIdentities.Sequence(30, 12), bytes[106..118]);
        Assert.Equal(bytes[..106], Pin().Header);
    }

    [Fact]
    public void PinBlob_RoundTrips()
    {
        PinProtectedIdentity blob = Pin();
        PinProtectedIdentity read = PinProtectedIdentity.FromBytes(blob.ToBytes());
        Assert.Equal(TestIdentities.A, read.PublicIdentity);
        Assert.Equal(DeviceKeyId, read.DeviceKeyId);
        Assert.Equal(blob.ToBytes(), read.ToBytes());
        Assert.Equal(blob.ToBytes(), PinProtectedIdentity.FromBase64Url(blob.ToBase64Url()).ToBytes());
    }

    [Fact]
    public void PasswordBlob_LayoutMatchesTheDesign()
    {
        byte[] bytes = Password().ToBytes();
        Assert.Equal([0x01, 0x02, 0x00, 66], bytes[..4]);
        Assert.Equal(TestIdentities.A.ToBytes(), bytes[4..70]);
        Assert.Equal(0x01, bytes[70]); // PBKDF2-SHA-256
        Assert.Equal(600_000, BinaryPrimitives.ReadInt32BigEndian(bytes.AsSpan(71, 4)));
        Assert.Equal(TestIdentities.Sequence(1, 16), bytes[75..91]);
        Assert.Equal(Wrapped(100).ToBytes(), bytes[91..169]);
        Assert.Equal(Wrapped(150).ToBytes(), bytes[169..]);
        Assert.Equal([0, 64], bytes[103..105]); // wrapped key length
        Assert.Equal(bytes[..91], Password().Header);
    }

    [Fact]
    public void PasswordBlob_RoundTrips()
    {
        PasswordProtectedIdentity read = PasswordProtectedIdentity.FromBytes(Password(123_456).ToBytes());
        Assert.Equal(TestIdentities.A, read.PublicIdentity);
        Assert.Equal(123_456, read.Iterations);
        Assert.Equal(Wrapped(100).ToBytes(), read.SigningKey.ToBytes());
        Assert.Equal(Password(123_456).ToBytes(), read.ToBytes());
        Assert.Equal(read.ToBytes(), PasswordProtectedIdentity.FromBase64Url(read.ToBase64Url()).ToBytes());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(99_999)]
    [InlineData(10_000_001)]
    [InlineData(int.MaxValue)]
    [InlineData(-1)]
    public void IterationsOutOfBoundsAreRejectedWhenDecoding(int iterations)
    {
        byte[] pin = Pin().ToBytes();
        BinaryPrimitives.WriteInt32BigEndian(pin.AsSpan(86), iterations);
        Assert.Throws<MessageFormatException>(() => PinProtectedIdentity.FromBytes(pin));

        byte[] password = Password().ToBytes();
        BinaryPrimitives.WriteInt32BigEndian(password.AsSpan(71), iterations);
        Assert.Throws<MessageFormatException>(() => PasswordProtectedIdentity.FromBytes(password));
    }

    [Theory]
    [InlineData(100_000)]
    [InlineData(10_000_000)]
    public void IterationBoundsAreInclusive(int iterations)
    {
        Assert.Equal(iterations, PasswordProtectedIdentity.FromBytes(Password(iterations).ToBytes()).Iterations);
        PinProtectedIdentity.FromBytes(Pin(iterations).ToBytes());
    }

    [Fact]
    public void BadHeadersAreRejected()
    {
        byte[] pin = Pin().ToBytes();
        byte[] password = Password().ToBytes();

        Assert.Throws<MessageFormatException>(() => PinProtectedIdentity.FromBytes(With(pin, 0, 0x02)));
        Assert.Throws<MessageFormatException>(() => PinProtectedIdentity.FromBytes(password));
        Assert.Throws<MessageFormatException>(() => PasswordProtectedIdentity.FromBytes(pin));
        Assert.Throws<MessageFormatException>(() => PasswordProtectedIdentity.FromBytes(With(password, 1, 0x09)));
        Assert.Throws<MessageFormatException>(() => PasswordProtectedIdentity.FromBytes(With(password, 70, 0x02))); // KDF
        Assert.Throws<MessageFormatException>(() => PasswordProtectedIdentity.FromBytes(With(password, 3, 65)));   // identity length
        Assert.Throws<UnsupportedSuiteException>(() => PasswordProtectedIdentity.FromBytes(With(password, 5, 0x7f))); // suite
        Assert.Throws<MessageFormatException>(() => PasswordProtectedIdentity.FromBytes([.. password, 0]));
        Assert.Throws<MessageFormatException>(() => PasswordProtectedIdentity.FromBase64Url("*"));
        Assert.Throws<ArgumentNullException>(() => PinProtectedIdentity.FromBase64Url(null!));
    }

    [Fact]
    public void EveryTruncationIsRejected()
    {
        byte[] pin = Pin().ToBytes();
        int minimumPin = 118 + (2 * (12 + 2 + 17)) + 16;
        for (int length = 0; length < minimumPin; length++)
        {
            Assert.Throws<MessageFormatException>(() => PinProtectedIdentity.FromBytes(pin.AsSpan(0, length)));
        }

        byte[] password = Password().ToBytes();
        for (int length = 0; length < password.Length; length++)
        {
            Assert.Throws<MessageFormatException>(() => PasswordProtectedIdentity.FromBytes(password.AsSpan(0, length)));
        }
    }

    [Fact]
    public void WrappedPair_MustBeExact()
    {
        byte[] pair = [.. Wrapped(1).ToBytes(), .. Wrapped(2).ToBytes()];
        (WrappedKey signing, WrappedKey agreement) = ProtectionFormat.ParseWrappedPair(pair);
        Assert.Equal(Wrapped(1).Data, signing.Data);
        Assert.Equal(Wrapped(2).Iv, agreement.Iv);
        Assert.Throws<MessageFormatException>(() => ProtectionFormat.ParseWrappedPair([.. pair, 0]));
        Assert.Throws<MessageFormatException>(() => ProtectionFormat.ParseWrappedPair(pair.AsSpan(0, pair.Length - 1)));

        byte[] tiny = [.. new byte[12], 0, 16, .. new byte[16]];
        Assert.Throws<MessageFormatException>(() => ProtectionFormat.ParseWrappedPair([.. tiny, .. tiny]));
    }

    [Fact]
    public void OptionsAreValidated()
    {
        IdentityProtector.Validate(new IdentityProtectionOptions());
        IdentityProtector.Validate(new IdentityProtectionOptions { PinIterations = 100_000, PasswordIterations = 10_000_000, MaxPinAttempts = 1, MinPinLength = 1 });

        Assert.Throws<ArgumentException>(() => IdentityProtector.Validate(new IdentityProtectionOptions { PinIterations = 99_999 }));
        Assert.Throws<ArgumentException>(() => IdentityProtector.Validate(new IdentityProtectionOptions { PasswordIterations = 10_000_001 }));
        Assert.Throws<ArgumentException>(() => IdentityProtector.Validate(new IdentityProtectionOptions { MaxPinAttempts = 0 }));
        Assert.Throws<ArgumentException>(() => IdentityProtector.Validate(new IdentityProtectionOptions { MinPinLength = 0 }));
        Assert.Throws<ArgumentException>(() => new IdentityProtector(Crypto.Default, new IndexedDbDeviceKeyStore(), Options.Create(new IdentityProtectionOptions { PinIterations = 1 })));
    }

    [Fact]
    public void AddSecureMessaging_RegistersProtectionServices()
    {
        using ServiceProvider provider = new ServiceCollection().AddWebCrypto().AddSecureMessaging().BuildServiceProvider();
        Assert.IsType<IndexedDbDeviceKeyStore>(provider.GetRequiredService<IDeviceKeyStore>());
        Assert.IsType<IdentityProtector>(provider.GetRequiredService<IIdentityProtector>());
    }

    [Fact]
    public void AddSecureMessaging_KeepsAnAppsOwnDeviceKeyStore()
    {
        var services = new ServiceCollection().AddWebCrypto();
        services.AddSingleton<IDeviceKeyStore, NullDeviceKeyStore>();
        using ServiceProvider provider = services.AddSecureMessaging().BuildServiceProvider();
        Assert.IsType<NullDeviceKeyStore>(provider.GetRequiredService<IDeviceKeyStore>());
    }

    private static byte[] With(byte[] data, int index, byte value)
    {
        byte[] copy = (byte[])data.Clone();
        copy[index] = value;
        return copy;
    }

    private sealed class NullDeviceKeyStore : IDeviceKeyStore
    {
        public ValueTask<Guid> CreateAsync() => throw new NotSupportedException();

        public ValueTask<CryptoKey?> GetAsync(Guid id) => ValueTask.FromResult<CryptoKey?>(null);

        public ValueTask<int> RecordFailedAttemptAsync(Guid id) => ValueTask.FromResult(0);

        public ValueTask ResetFailedAttemptsAsync(Guid id) => ValueTask.CompletedTask;

        public ValueTask DeleteAsync(Guid id) => ValueTask.CompletedTask;
    }
}
