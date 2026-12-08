namespace Calck.Auth;

public class CalckException : Exception
{
    public string Code { get; }

    public CalckException(string code, string? message = null)
        : base(string.IsNullOrEmpty(message) ? code : $"{code}: {message}")
    {
        Code = code;
    }
}
