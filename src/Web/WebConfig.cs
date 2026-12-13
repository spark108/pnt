namespace Pnt.Web;

record WebConfig(string Id, bool Enabled, string Salt, string Hash, long Version);
