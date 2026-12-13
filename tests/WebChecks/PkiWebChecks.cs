using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Pnt;

static class PkiWebChecks
{
    internal static JsonElement Fixture(string coordinator) => JsonSerializer.SerializeToElement(new
    {
        coordinator,
        backupPath = "/var/lib/pnt/pki-private/root-ca.key",
        certificates = new[]
        {
            new { node = coordinator, profile = "acp", purpose = "HTTPS для ACP", serial = "01", issued = App.Now,
                notBefore = App.Now, notAfter = App.Now + 90L * 86400000, status = "active", applied = true }
        },
        journal = new[] { new { at = App.Now, node = coordinator, profile = "acp", action = "issued", result = "ok" } }
    }, App.Json);

    internal static async Task Run(Store db, X509Certificate2 identity, ProxyService proxy, string coordinator)
    {
        var now = DateTimeOffset.UtcNow;
        var cryptoData = Directory.CreateDirectory(Path.Combine(App.Dir, "pki-web-crypto")).FullName;
        var names = new[] { "127.0.0.1" };
        using var authority = PntPkiAuthority.Open(cryptoData);
        using var root = X509Certificate2.CreateFromPem(authority.RootPem);
        var csr = PntPkiCrypto.CreateAcpRequest(cryptoData, coordinator, names);
        var firstLeaf = authority.IssueAcp(coordinator, csr, names, now);
        var nextLeaf = authority.IssueAcp(coordinator, csr, names, now.AddMinutes(1));
        SslStreamCertificateContext Endpoint(PntPkiLeaf leaf) => PntPkiCrypto.OpenAcpEndpoint(cryptoData, coordinator, leaf,
            authority.RootPem, authority.RootFingerprint, names, DateTimeOffset.UtcNow);

        SslStreamCertificateContext? context = null;
        var required = false;
        var panel = new WebPanel(db, identity, proxy, listenPort: 0)
        {
            PkiCertificate = () => Volatile.Read(ref context),
            PkiRequired = () => Volatile.Read(ref required),
            PkiCoordinator = () => coordinator,
            ReadPki = _ => Task.FromResult(Fixture(coordinator))
        };
        await panel.Refresh();
        try
        {
            var uri = new Uri($"https://127.0.0.1:{panel.ListeningPort}");
            using (var standalone = new HttpClient(new HttpClientHandler
                   { ServerCertificateCustomValidationCallback = (_, certificate, _, _) => certificate?.Subject == "CN=PNT Web" })
                   { BaseAddress = uri, Timeout = TimeSpan.FromSeconds(8) })
                Assert((await standalone.GetAsync("/api/pki")).StatusCode == HttpStatusCode.Unauthorized,
                    "A standalone ACP did not use its local certificate.");
            Volatile.Write(ref required, true);
            using (var waiting = Client(uri, root, firstLeaf.Serial))
            {
                try
                {
                    await waiting.GetAsync("/api/pki");
                    throw new Exception("Managed ACP accepted HTTPS before receiving its certificate.");
                }
                catch (HttpRequestException) { }
            }
            Volatile.Write(ref context, Endpoint(firstLeaf));
            using (var first = Client(uri, root, firstLeaf.Serial))
            {
                Assert((await first.GetAsync("/api/pki")).StatusCode == HttpStatusCode.Unauthorized,
                    "PKI API accepted an unauthenticated request.");
                first.DefaultRequestHeaders.Authorization = Credentials();
                var cluster = await first.GetFromJsonAsync<JsonElement>("/api/pki");
                Assert(cluster.GetProperty("certificates")[0].GetProperty("applied").GetBoolean() &&
                    cluster.GetProperty("journal")[0].GetProperty("action").GetString() == "issued",
                    "PKI API did not expose the certificate and journal.");
                Assert((await first.GetAsync("/api/pki?target=" + coordinator)).IsSuccessStatusCode &&
                    (await first.GetAsync("/api/pki?target=0000000000000000")).StatusCode == HttpStatusCode.NotFound,
                    "PKI API did not restrict the selected-node scope to the coordinator.");
            }
            Volatile.Write(ref context, Endpoint(nextLeaf));
            using var renewed = Client(uri, root, nextLeaf.Serial);
            renewed.DefaultRequestHeaders.Authorization = Credentials();
            Assert((await renewed.GetAsync("/api/pki")).IsSuccessStatusCode,
                "New HTTPS connections did not pick up the renewed leaf on the same listener.");
            Console.WriteLine("PASS: managed ACP waits for its directly root-signed certificate and rotates TLS without a restart. PKI API scope and authentication verified.");
        }
        finally { await panel.Stop(); }
    }

    static HttpClient Client(Uri uri, X509Certificate2 root, string serial) => new(new SocketsHttpHandler
    {
        UseProxy = false,
        SslOptions = new SslClientAuthenticationOptions
        {
            AllowTlsResume = false,
            CertificateChainPolicy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                CustomTrustStore = { root },
                RevocationMode = X509RevocationMode.NoCheck,
                DisableCertificateDownloads = true
            },
            RemoteCertificateValidationCallback = (_, presented, chain, errors) =>
                errors == SslPolicyErrors.None && presented?.GetSerialNumberString() == serial &&
                chain is { ChainElements.Count: 2 } && chain.ChainElements[1].Certificate.RawData.AsSpan().SequenceEqual(root.RawData)
        }
    }) { BaseAddress = uri, Timeout = TimeSpan.FromSeconds(8) };

    static AuthenticationHeaderValue Credentials() => new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes("admin:web-test-password")));

    static void Assert(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }
}
