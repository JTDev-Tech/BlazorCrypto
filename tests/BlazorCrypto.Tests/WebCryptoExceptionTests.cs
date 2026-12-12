using System.Security.Cryptography;

namespace BlazorCrypto.Tests;

public class WebCryptoExceptionTests
{
    [Fact]
    public void ParsesTaggedMessage()
    {
        var inner = new InvalidOperationException();
        var ex = WebCryptoException.FromJavaScriptMessage("[WebCrypto:OperationError] The operation failed.", inner);
        Assert.Equal("OperationError", ex.Name);
        Assert.Equal("OperationError: The operation failed.", ex.Message);
        Assert.Same(inner, ex.InnerException);
        Assert.IsAssignableFrom<CryptographicException>(ex);
    }

    [Fact]
    public void ParsesTagAfterPrefixAndDropsStack()
    {
        var ex = WebCryptoException.FromJavaScriptMessage("Error: [WebCrypto:DataError] Bad key.\n    at foo (bar.js:1:1)", null);
        Assert.Equal("DataError", ex.Name);
        Assert.Equal("DataError: Bad key.", ex.Message);
    }

    [Fact]
    public void TagWithoutMessageUsesName()
    {
        var ex = WebCryptoException.FromJavaScriptMessage("[WebCrypto:OperationError] ", null);
        Assert.Equal("OperationError", ex.Message);
    }

    [Theory]
    [InlineData("Something else broke")]
    [InlineData("[WebCrypto:")]
    [InlineData("[WebCrypto:]")]
    [InlineData("")]
    [InlineData(null)]
    public void UntaggedMessagesUseGenericName(string? message)
    {
        var ex = WebCryptoException.FromJavaScriptMessage(message, null);
        Assert.Equal("Error", ex.Name);
        Assert.Equal(message ?? string.Empty, ex.Message);
    }

    [Fact]
    public void Constructors()
    {
        Assert.Equal("Error", new WebCryptoException().Name);
        Assert.Equal("m", new WebCryptoException("m").Message);
        Assert.Equal("NotSupportedError", new WebCryptoException("NotSupportedError", "m", null).Name);
    }
}
