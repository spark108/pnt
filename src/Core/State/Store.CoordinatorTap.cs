using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Cluster;
using Pnt.Tap;

namespace Pnt.Core;

sealed partial class Store
{
    internal SignedCoordinatorTap? ChangeCoordinatorTap(Func<TapConfig?, TapPool?, SignedCoordinatorTap?, SignedCoordinatorTap?> change,
        X509Certificate2? publisher = null) => WriteCoordinatorMetadata((read, write) =>
    {
        T? Get<T>(string key) => JsonSerializer.Deserialize<T>(read(key) ?? "null", App.Json);
        var result = change(Get<TapConfig>(TapConfigKey), Get<TapPool>(TapPoolKey), Get<SignedCoordinatorTap>(CoordinatorTap.Key));
        if (result is not null)
        {
            if (publisher is not null) CoordinatorTickets.RecordTap(read, write, this, publisher, result.Map);
            write(TapConfigKey, result.Map.Config);
            write(TapPoolKey, result.Map.Pool);
            write(CoordinatorTap.Key, result);
        }
        return result;
    });
}
