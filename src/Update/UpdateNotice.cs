namespace Pnt.Update;

record UpdateNotice(string Id, string Commit, long Version, UpdateWave? Wave = null);
