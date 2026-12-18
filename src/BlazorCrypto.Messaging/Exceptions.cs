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
