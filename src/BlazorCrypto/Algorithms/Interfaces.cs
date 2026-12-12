namespace BlazorCrypto;

/// <summary>A set of algorithm parameters. Implemented only by <see cref="Algorithm"/> and its derived types.</summary>
public interface IAlgorithm
{
    /// <summary>The Web Crypto algorithm name.</summary>
    string Name { get; }
}

/// <summary>Parameters accepted by <see cref="ISubtleCrypto.EncryptAsync"/> and <see cref="ISubtleCrypto.DecryptAsync"/>.</summary>
public interface IEncryptAlgorithm : IAlgorithm;

/// <summary>Parameters accepted by <see cref="ISubtleCrypto.SignAsync"/> and <see cref="ISubtleCrypto.VerifyAsync"/>.</summary>
public interface ISignAlgorithm : IAlgorithm;

/// <summary>Parameters for <see cref="ISubtleCrypto.GenerateKeyAsync(ISecretKeyGenAlgorithm, bool, KeyUsages)"/>, which generates a single secret key.</summary>
public interface ISecretKeyGenAlgorithm : IAlgorithm;

/// <summary>Parameters for <see cref="ISubtleCrypto.GenerateKeyAsync(IKeyPairGenAlgorithm, bool, KeyUsages)"/>, which generates a key pair.</summary>
public interface IKeyPairGenAlgorithm : IAlgorithm;

/// <summary>The <c>algorithm</c> argument of <see cref="ISubtleCrypto.DeriveKeyAsync"/> and <see cref="ISubtleCrypto.DeriveBitsAsync"/>.</summary>
public interface IKeyDeriveAlgorithm : IAlgorithm;

/// <summary>The <c>derivedKeyType</c> argument of <see cref="ISubtleCrypto.DeriveKeyAsync"/>.</summary>
public interface IDerivedKeyAlgorithm : IAlgorithm;

/// <summary>
/// The <c>algorithm</c> argument of <see cref="ISubtleCrypto.ImportKeyAsync(KeyFormat, ReadOnlyMemory{byte}, IKeyImportAlgorithm, bool, KeyUsages)"/>
/// and the <c>unwrappedKeyAlgorithm</c> argument of <see cref="ISubtleCrypto.UnwrapKeyAsync"/>.
/// </summary>
public interface IKeyImportAlgorithm : IAlgorithm;

/// <summary>The <c>wrapAlgorithm</c> / <c>unwrapAlgorithm</c> argument of <see cref="ISubtleCrypto.WrapKeyAsync"/> and <see cref="ISubtleCrypto.UnwrapKeyAsync"/>.</summary>
public interface IWrapAlgorithm : IAlgorithm;
