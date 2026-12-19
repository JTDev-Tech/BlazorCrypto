namespace BlazorCrypto.Messaging;

/// <summary>Settings for <see cref="SecureMessenger"/>.</summary>
public sealed class SecureMessagingOptions
{
    /// <summary>The default for <see cref="MaxMessageSize"/>: 20 MiB.</summary>
    public const int DefaultMaxMessageSize = 20 * 1024 * 1024;

    /// <summary>The largest sealed message accepted when sealing or opening, in bytes. Default 20 MiB.</summary>
    public int MaxMessageSize { get; set; } = DefaultMaxMessageSize;

    /// <summary>The clock used for <see cref="OpenedMessage{T}.SentAt"/>. Default <see cref="TimeProvider.System"/>.</summary>
    public TimeProvider TimeProvider { get; set; } = TimeProvider.System;
}

/// <summary>Per-message settings for <see cref="ISecureMessenger.SealAsync{T}(T, Serialization.IMessageSerializer{T}, PrivateIdentity, PublicIdentity, SealOptions?)"/>.</summary>
public sealed class SealOptions
{
    /// <summary>How to pad the message to hide its exact size. Default <see cref="MessagePadding.None"/>.</summary>
    public MessagePadding Padding { get; init; } = MessagePadding.None;

    /// <summary>
    /// Whether the sender is added as a recipient too, so the sender can open the message later, for example on
    /// another device. Default <see langword="false"/>. Adds about 80 bytes; the content is encrypted only once.
    /// </summary>
    public bool IncludeSender { get; init; }
}

/// <summary>Padding applied before encryption.</summary>
public enum MessagePadding
{
    /// <summary>No padding: the sealed size reveals the content size.</summary>
    None,

    /// <summary>Pad to the Padmé length, leaking at most about 12% extra size and O(log log n) bits of the length.</summary>
    Padme,
}
