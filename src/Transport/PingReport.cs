namespace Pnt.Transport;

record PingReport(string Source, string Target, double Ms, long Updated, bool Direct = false, string[]? Route = null);
