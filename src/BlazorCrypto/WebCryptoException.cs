using System.Security.Cryptography;

namespace BlazorCrypto;

/// <summary>
/// Thrown when a Web Crypto operation fails in the browser. <see cref="Name"/> holds the name of the
/// JavaScript error, usually a <c>DOMException</c> name.
/// </summary>
/// <remarks>
/// Common names are <c>"OperationError"</c> (e.g. decryption or authentication failed),
/// <c>"InvalidAccessError"</c> (the key does not allow the operation), <c>"NotSupportedError"</c>
/// (the browser does not support the algorithm), <c>"DataError"</c> (bad key data),
/// <c>"SyntaxError"</c> (no usages given where some are required), <c>"QuotaExceededError"</c> and <c>"TypeError"</c>.
/// </remarks>
public sealed class WebCryptoException : CryptographicException
{
    private const string Tag = "[WebCrypto:";

    /// <summary>Creates an exception.</summary>
    public WebCryptoException()
        : this("Error", "A Web Crypto operation failed.", null)
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public WebCryptoException(string message)
        : this("Error", message, null)
    {
    }

    /// <summary>Creates an exception with a message and inner exception.</summary>
    public WebCryptoException(string message, Exception? innerException)
        : this("Error", message, innerException)
    {
    }

    /// <summary>Creates an exception with an error name, message and inner exception.</summary>
    /// <param name="name">The JavaScript error name, e.g. <c>"OperationError"</c>.</param>
    /// <param name="message">The error message.</param>
    /// <param name="innerException">The exception that caused this one.</param>
    public WebCryptoException(string name, string message, Exception? innerException)
        : base(message, innerException)
    {
        Name = name;
    }

    /// <summary>The JavaScript error name, e.g. <c>"OperationError"</c> or <c>"NotSupportedError"</c>.</summary>
    public string Name { get; }

    /// <summary>Builds an exception from the message of an error thrown by blazorcrypto.js.</summary>
    internal static WebCryptoException FromJavaScriptMessage(string? message, Exception? innerException)
    {
        message ??= string.Empty;
        var start = message.IndexOf(Tag, StringComparison.Ordinal);
        if (start >= 0)
        {
            var nameStart = start + Tag.Length;
            var end = message.IndexOf(']', nameStart);
            if (end > nameStart)
            {
                var name = message[nameStart..end];
                var text = message[(end + 1)..].Trim();
                var newline = text.IndexOf('\n', StringComparison.Ordinal);
                if (newline >= 0)
                {
                    text = text[..newline].TrimEnd();
                }

                return new WebCryptoException(name, text.Length == 0 ? name : $"{name}: {text}", innerException);
            }
        }

        return new WebCryptoException("Error", message, innerException);
    }
}
