namespace Pnt.Vpn;

record VpnNotification(string Id, string Client, string Text, long Created)
{
    internal const int PageSize = 64;
    internal const int MaxTextLength = 1024;

    internal bool Valid() => Guid.TryParseExact(Id, "N", out _) &&
        Client is { Length: 16 } && Client.All(Uri.IsHexDigit) &&
        Text is { Length: > 0 and <= MaxTextLength } && !string.IsNullOrWhiteSpace(Text) &&
        Created is > 0 and <= 253402300799999;
}
