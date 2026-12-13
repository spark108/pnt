using Microsoft.Data.Sqlite;

namespace Pnt.Core;

sealed partial class Store
{
    internal string VpnRuntimeLockPath => Path.Combine(readConnectionString is null ? App.Dir :
        Path.GetDirectoryName(Path.GetFullPath(new SqliteConnectionStringBuilder(readConnectionString).DataSource))!, "vpn-runtime.lock");
}
