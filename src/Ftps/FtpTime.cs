using System.Globalization;

namespace Pnt.Ftps;

internal static class FtpTime
{
    internal static string Format(DateTime utc) => utc.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture);
    internal static string Format(long unixMilliseconds) => Format(unixMilliseconds is >= 0 and <= 253402300799999
        ? DateTimeOffset.FromUnixTimeMilliseconds(unixMilliseconds).UtcDateTime : DateTime.UnixEpoch);
}
