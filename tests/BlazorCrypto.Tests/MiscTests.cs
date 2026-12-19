using BlazorCrypto.Interop;
using Microsoft.Extensions.DependencyInjection;

namespace BlazorCrypto.Tests;

public class MiscTests
{
    [Fact]
    public void Bytes_ReusesWholeArrays()
    {
        var array = new byte[] { 1, 2, 3 };
        Assert.Same(array, Bytes.ToArray(array));
    }

    [Fact]
    public void Bytes_CopiesSlices()
    {
        var array = new byte[] { 1, 2, 3, 4 };
        var slice = Bytes.ToArray(array.AsMemory(1, 2));
        Assert.Equal(new byte[] { 2, 3 }, slice);
        Assert.NotSame(array, slice);
        Assert.Empty(Bytes.ToArray(ReadOnlyMemory<byte>.Empty));
    }

    [Fact]
    public void AddWebCrypto_RegistersSingletons()
    {
        using var provider = new ServiceCollection().AddWebCrypto().BuildServiceProvider();
        Assert.Same(Crypto.Default, provider.GetRequiredService<ICrypto>());
        Assert.Same(Crypto.Default.Subtle, provider.GetRequiredService<ISubtleCrypto>());
        Assert.Same(provider.GetRequiredService<ICrypto>().Subtle, provider.GetRequiredService<ISubtleCrypto>());
    }

    [Fact]
    public void SynchronousMembersRequireInitialization()
    {
        Assert.False(Crypto.IsInitialized);
        Assert.Throws<InvalidOperationException>(() => Crypto.Default.GetRandomValues(new byte[1]));
        Assert.Throws<InvalidOperationException>(() => Crypto.Default.RandomUuid());
    }

    [Fact]
    public void CryptoKeyPair_DeconstructsAndDisposesBoth()
    {
        var publicKey = new CryptoKey(null, KeyType.Public, true, new KeyAlgorithm("Ed25519"), KeyUsages.Verify);
        var privateKey = new CryptoKey(null, KeyType.Private, false, new KeyAlgorithm("Ed25519"), KeyUsages.Sign);
        using var pair = new CryptoKeyPair(publicKey, privateKey);
        var (pub, priv) = pair;
        Assert.Same(publicKey, pub);
        Assert.Same(privateKey, priv);
        Assert.Throws<ArgumentNullException>(() => new CryptoKeyPair(null!, privateKey));
    }

    [Fact]
    public void CryptoKeyFromJSObject_RejectsNull() =>
        Assert.Throws<ArgumentNullException>(() => CryptoKey.FromJSObject(null!));
}
