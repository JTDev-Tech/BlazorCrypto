using System.Security.Cryptography;

namespace BlazorCrypto.Messaging;

/// <summary>Base type of the errors thrown by BlazorCrypto.Messaging.</summary>
public class SecureMessagingException : CryptographicException
{
    /// <summary>Creates an exception.</summary>
    public SecureMessagingException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public SecureMessagingException(string message) : base(message)
    {
    }

    /// <summary>Creates an exception with a message and inner exception.</summary>
    public SecureMessagingException(string message, Exception? innerException) : base(message, innerException)
    {
    }
}

/// <summary>The data is not a valid message or identity: unknown version, bad flags, truncated, malformed or too large.</summary>
public sealed class MessageFormatException : SecureMessagingException
{
    /// <summary>Creates an exception.</summary>
    public MessageFormatException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public MessageFormatException(string message) : base(message)
    {
    }

    /// <summary>Creates an exception with a message and inner exception.</summary>
    public MessageFormatException(string message, Exception? innerException) : base(message, innerException)
    {
    }
}

/// <summary>The suite is unknown, the browser does not support it, or two identities use different suites.</summary>
public sealed class UnsupportedSuiteException : SecureMessagingException
{
    /// <summary>Creates an exception.</summary>
    public UnsupportedSuiteException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public UnsupportedSuiteException(string message) : base(message)
    {
    }

    /// <summary>Creates an exception with a message and inner exception.</summary>
    public UnsupportedSuiteException(string message, Exception? innerException) : base(message, innerException)
    {
    }
}

/// <summary>Decryption or signature verification failed: the message was changed, or is not for this recipient.</summary>
public sealed class MessageAuthenticationException : SecureMessagingException
{
    /// <summary>Creates an exception.</summary>
    public MessageAuthenticationException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public MessageAuthenticationException(string message) : base(message)
    {
    }

    /// <summary>Creates an exception with a message and inner exception.</summary>
    public MessageAuthenticationException(string message, Exception? innerException) : base(message, innerException)
    {
    }
}

/// <summary>The message's sender is not known to the <see cref="ISenderResolver"/>, or is not the expected sender.</summary>
public sealed class UnknownSenderException : SecureMessagingException
{
    /// <summary>Creates an exception.</summary>
    public UnknownSenderException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public UnknownSenderException(string message) : base(message)
    {
    }

    /// <summary>Creates an exception with a message and inner exception.</summary>
    public UnknownSenderException(string message, Exception? innerException) : base(message, innerException)
    {
    }
}

/// <summary>The PIN is wrong, or the PIN-protected blob was changed.</summary>
public sealed class IncorrectPinException : SecureMessagingException
{
    /// <summary>Creates an exception.</summary>
    public IncorrectPinException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public IncorrectPinException(string message) : base(message)
    {
    }

    /// <summary>Creates an exception with a message and inner exception.</summary>
    public IncorrectPinException(string message, Exception? innerException) : base(message, innerException)
    {
    }

    /// <summary>Wrong PINs still allowed before the device key is deleted.</summary>
    public int RemainingAttempts { get; init; }
}

/// <summary>Too many wrong PINs: the device key was deleted. Restore the identity from its password backup.</summary>
public sealed class PinAttemptsExceededException : SecureMessagingException
{
    /// <summary>Creates an exception.</summary>
    public PinAttemptsExceededException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public PinAttemptsExceededException(string message) : base(message)
    {
    }

    /// <summary>Creates an exception with a message and inner exception.</summary>
    public PinAttemptsExceededException(string message, Exception? innerException) : base(message, innerException)
    {
    }
}

/// <summary>The PIN-protected blob's device key is not on this device: it belongs to another device, or was forgotten.</summary>
public sealed class DeviceKeyNotFoundException : SecureMessagingException
{
    /// <summary>Creates an exception.</summary>
    public DeviceKeyNotFoundException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public DeviceKeyNotFoundException(string message) : base(message)
    {
    }

    /// <summary>Creates an exception with a message and inner exception.</summary>
    public DeviceKeyNotFoundException(string message, Exception? innerException) : base(message, innerException)
    {
    }
}

/// <summary>The backup password is wrong, or the backup was changed.</summary>
public sealed class IncorrectPasswordException : SecureMessagingException
{
    /// <summary>Creates an exception.</summary>
    public IncorrectPasswordException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public IncorrectPasswordException(string message) : base(message)
    {
    }

    /// <summary>Creates an exception with a message and inner exception.</summary>
    public IncorrectPasswordException(string message, Exception? innerException) : base(message, innerException)
    {
    }
}

/// <summary>
/// Two valid rotation statements disagree about the same identity: different successors, or one rotating and one
/// revoking it, or a chain that comes back to an identity it already left. Only someone holding the committed next
/// keys can make either, so the owner made both (for example from two devices) or the next keys have leaked. Don't
/// follow either automatically: ask the users to compare safety numbers.
/// </summary>
public sealed class RotationConflictException : SecureMessagingException
{
    /// <summary>Creates an exception.</summary>
    public RotationConflictException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public RotationConflictException(string message) : base(message)
    {
    }

    /// <summary>Creates an exception with a message and inner exception.</summary>
    public RotationConflictException(string message, Exception? innerException) : base(message, innerException)
    {
    }
}
