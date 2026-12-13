using System.Formats.Asn1;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Runtime.Versioning;
using System.Text;

namespace Pnt;

internal sealed record PntPkiLeaf(string Pem, string Fingerprint, string Serial, DateTimeOffset NotBefore, DateTimeOffset NotAfter);

internal sealed partial class PntPkiAuthority : IDisposable
{
    readonly X509Certificate2 root;
    readonly X509Certificate2 issuer;

    PntPkiAuthority(string directory, X509Certificate2 root, X509Certificate2 issuer)
    {
        this.root = root;
        this.issuer = issuer;
        RootKeyPath = Path.Combine(directory, "root-ca.key");
    }

    internal string RootKeyPath { get; }
    internal string RootPem => root.ExportCertificatePem();
    internal string IssuerPem => issuer.ExportCertificatePem();
    internal string RootFingerprint => PntPkiCrypto.Fingerprint(root);
    internal string IssuerFingerprint => PntPkiCrypto.Fingerprint(issuer);

    internal static PntPkiAuthority Open(string dataDirectory, string? expectedRootFingerprint = null,
        string? expectedIssuerFingerprint = null)
    {
        if (expectedRootFingerprint is null && expectedIssuerFingerprint is not null)
            throw new ArgumentException("Для проверки выпускающего ЦС требуется отпечаток корня.");
        var directory = PntPkiPrivate.DirectoryPath(dataDirectory);
        using var lease = PntPkiPrivate.Lock(directory, "authority.lock");
        var now = DateTimeOffset.UtcNow;
        var root = Load(directory, "root-ca", expectedRootFingerprint, key =>
            CaRequest("PNT Cluster Root CA", 1, key).CreateSelfSigned(now.AddMinutes(-5), now.AddYears(10)));
        try
        {
            PntPkiCrypto.ValidateRoot(root, expectedRootFingerprint ?? PntPkiCrypto.Fingerprint(root), now);
            var issuer = Load(directory, "issuing-ca", expectedIssuerFingerprint, key =>
                CaRequest("PNT Cluster Issuing CA", 0, key, root).Create(root,
                    Later(now.AddMinutes(-5), root.NotBefore.ToUniversalTime()),
                    Earlier(now.AddYears(5), root.NotAfter.ToUniversalTime()), NewSerial()));
            try
            {
                PntPkiCrypto.ValidateIssuer(issuer, root, now);
                return new(directory, root, issuer);
            }
            catch { issuer.Dispose(); throw; }
        }
        catch { root.Dispose(); throw; }
    }

    static X509Certificate2 Load(string directory, string basename, string? expectedFingerprint,
        Func<ECDsa, X509Certificate2> create)
    {
        var keyPath = Path.Combine(directory, basename + ".key");
        var certPath = Path.Combine(directory, basename + ".crt");
        var saved = PntPkiPrivate.ReadIfExists(certPath);
        if (saved is null && expectedFingerprint is not null)
            throw new IOException("Опубликованный сертификат ЦС отсутствует в локальном хранилище. Требуется восстановление.");
        using var key = PntPkiPrivate.LoadKey(keyPath, allowCreate: saved is null && expectedFingerprint is null);
        using var publicCertificate = saved is null ? create(key) : X509Certificate2.CreateFromPem(saved);
        var fingerprint = PntPkiCrypto.Fingerprint(publicCertificate);
        if (expectedFingerprint is not null && !PntPkiCrypto.SameFingerprint(fingerprint, expectedFingerprint))
            throw new CryptographicException("Локальный сертификат ЦС не совпадает с опубликованным.");
        var certificate = publicCertificate.HasPrivateKey
            ? X509Certificate2.CreateFromPem(publicCertificate.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem())
            : publicCertificate.CopyWithPrivateKey(key);
        try
        {
            if (saved is null) PntPkiPrivate.Write(certPath, certificate.ExportCertificatePem());
            return certificate;
        }
        catch { certificate.Dispose(); throw; }
    }

    static CertificateRequest CaRequest(string commonName, int pathLength, ECDsa key, X509Certificate2? parent = null)
    {
        var request = new CertificateRequest($"CN={commonName}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, pathLength, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        if (parent is not null)
            request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(parent, true, false));
        return request;
    }

    internal PntPkiLeaf IssueAcp(string nodeId, byte[] csr, IReadOnlyCollection<string> allowedNames, DateTimeOffset now) =>
        Issue(nodeId, PntPkiCrypto.AcpProfile, csr, allowedNames, now);

    internal PntPkiLeaf Issue(string nodeId, string profile, byte[] csr, IReadOnlyCollection<string> allowedNames, DateTimeOffset now)
    {
        var request = PntPkiCrypto.LoadRequest(nodeId, profile, csr, allowedNames);
        PntPkiCrypto.ValidateIssuer(issuer, root, now);
        var start = Later(now.AddMinutes(-5), issuer.NotBefore.ToUniversalTime());
        var end = Earlier(now.AddDays(90), issuer.NotAfter.ToUniversalTime());
        if (end <= now) throw new CryptographicException("Срок выпускающего ЦС истёк.");
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
        using var leaf = request.Create(issuer, start, end, NewSerial());
        return PntPkiCrypto.Describe(leaf);
    }

    static DateTimeOffset Earlier(DateTimeOffset first, DateTimeOffset second) => first <= second ? first : second;
    static DateTimeOffset Later(DateTimeOffset first, DateTimeOffset second) => first >= second ? first : second;

    static byte[] NewSerial()
    {
        var value = RandomNumberGenerator.GetBytes(20);
        value[0] = (byte)(value[0] & 0x7f);
        if (value[0] == 0) value[0] = 1;
        return value;
    }

    public void Dispose()
    {
        issuer.Dispose();
        root.Dispose();
    }
}

internal static class PntPkiCrypto
{
    internal const string AcpProfile = "acp";
    internal const string FtpsProfile = "ftps";
    internal const int MaxRequestBytes = 12 * 1024;
    const int MaxNames = 32;
    const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    const string SubjectAlternativeName = "2.5.29.17";
    const string P256 = "1.2.840.10045.3.1.7";

    internal static string Fingerprint(X509Certificate2 certificate) =>
        Convert.ToHexStringLower(certificate.GetCertHash(HashAlgorithmName.SHA256));

    internal static bool SameFingerprint(string first, string second) =>
        first.Length == 64 && second.Length == 64 && string.Equals(first, second, StringComparison.OrdinalIgnoreCase);

    internal static string[] NormalizeNames(IEnumerable<string> names)
    {
        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (var name in names)
        {
            if (name is null || name.Length == 0 || name.Length > 253)
                throw new ArgumentException("Некорректное имя или IP-адрес ACP.");
            if (IPAddress.TryParse(name, out var ip))
            {
                if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
                    ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.ScopeId != 0)
                    throw new ArgumentException("Сертификат ACP требует конкретного IP-адреса без идентификатора интерфейса.");
                result.Add(ip.ToString());
            }
            else
            {
                var dns = name.EndsWith('.') ? name[..^1] : name;
                var ascii = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(dns).ToLowerInvariant();
                if (ascii.Length > 253 || ascii.Split('.').Any(label => label.Length is 0 or > 63 ||
                    label[0] == '-' || label[^1] == '-' || label.Any(ch => !char.IsAsciiLetterOrDigit(ch) && ch != '-')))
                    throw new ArgumentException("Некорректное DNS-имя ACP.");
                result.Add(ascii);
            }
            if (result.Count > MaxNames) throw new ArgumentException("Превышено число имён ACP.");
        }
        if (result.Count == 0) throw new ArgumentException("Сертификат ACP требует DNS-имя или IP-адрес.");
        return result.Order(StringComparer.Ordinal).ToArray();
    }

    internal static byte[] CreateAcpRequest(string dataDirectory, string nodeId, IReadOnlyCollection<string> names,
        bool rotateKey = false) => CreateRequest(dataDirectory, nodeId, AcpProfile, names, rotateKey);

    internal static byte[] CreateRequest(string dataDirectory, string nodeId, string profile, IReadOnlyCollection<string> names,
        bool rotateKey = false)
    {
        var subject = ProfileSubject(nodeId, profile);
        var san = BuildSan(names);
        var directory = PntPkiPrivate.DirectoryPath(dataDirectory);
        using var lease = PntPkiPrivate.Lock(directory, profile + ".lock");
        var keyPath = Path.Combine(directory, profile + "-current.key");
        var current = rotateKey ? null : PntPkiPrivate.ReadIfExists(keyPath);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        if (current is not null) key.ImportFromPem(current);
        RequireP256(key);
        var pem = current ?? key.ExportPkcs8PrivateKeyPem();
        var versionPath = EndpointKeyPath(directory, profile, key);
        if (PntPkiPrivate.ReadIfExists(versionPath) is null) PntPkiPrivate.Write(versionPath, pem);
        if (current is null) PntPkiPrivate.Write(keyPath, pem);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(san);
        return Encoding.ASCII.GetBytes(request.CreateSigningRequestPem());
    }

    internal static CertificateRequest LoadRequest(string nodeId, string profile, byte[] bytes, IReadOnlyCollection<string> allowedNames)
    {
        var subject = ProfileSubject(nodeId, profile);
        if (bytes.Length is 0 or > MaxRequestBytes) throw new CryptographicException("Недопустимый размер CSR.");
        var pem = Encoding.ASCII.GetString(bytes);
        if (!PemEncoding.TryFind(pem, out var fields) || !pem.AsSpan()[fields.Label].SequenceEqual("CERTIFICATE REQUEST") ||
            !pem.AsSpan()[..fields.Location.Start].Trim().IsEmpty || !pem.AsSpan()[fields.Location.End..].Trim().IsEmpty)
            throw new CryptographicException("Ожидается один CSR в формате PEM.");
        var request = CertificateRequest.LoadSigningRequestPem(pem, HashAlgorithmName.SHA256,
            CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        using var key = request.PublicKey.GetECDsaPublicKey();
        RequireP256(key);
        if (!request.SubjectName.RawData.AsSpan().SequenceEqual(subject.RawData))
            throw new CryptographicException("CSR относится к другому узлу или профилю.");
        if (request.CertificateExtensions.Count != 1 || request.CertificateExtensions[0].Oid?.Value != SubjectAlternativeName ||
            !ReadNames(request.CertificateExtensions[0]).SequenceEqual(NormalizeNames(allowedNames), StringComparer.Ordinal))
            throw new CryptographicException("В CSR указаны недопустимые расширения или имена службы.");

        // The issuer supplies the entire extension profile after verifying the signed request.
        request.CertificateExtensions.Clear();
        request.CertificateExtensions.Add(BuildSan(allowedNames));
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(ServerAuthentication) }, false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request;
    }

    internal static SslStreamCertificateContext OpenAcpEndpoint(string dataDirectory, string nodeId, PntPkiLeaf leaf,
        string rootPem, string issuerPem, string expectedRootFingerprint, IReadOnlyCollection<string> names, DateTimeOffset now) =>
        OpenEndpoint(dataDirectory, nodeId, AcpProfile, leaf, rootPem, issuerPem, expectedRootFingerprint, names, now);

    internal static SslStreamCertificateContext OpenEndpoint(string dataDirectory, string nodeId, string profile, PntPkiLeaf leaf,
        string rootPem, string issuerPem, string expectedRootFingerprint, IReadOnlyCollection<string> names, DateTimeOffset now)
    {
        var subject = ProfileSubject(nodeId, profile);
        using var root = X509Certificate2.CreateFromPem(rootPem);
        ValidateRoot(root, expectedRootFingerprint, now);
        using var issuer = X509Certificate2.CreateFromPem(issuerPem);
        ValidateIssuer(issuer, root, now);
        using var publicLeaf = X509Certificate2.CreateFromPem(leaf.Pem);
        var actual = Describe(publicLeaf);
        if (!SameFingerprint(leaf.Fingerprint, actual.Fingerprint) || leaf.Serial != actual.Serial ||
            leaf.NotBefore != actual.NotBefore || leaf.NotAfter != actual.NotAfter ||
            !publicLeaf.SubjectName.RawData.AsSpan().SequenceEqual(subject.RawData))
            throw new CryptographicException("Сертификат службы не совпадает с данными о выпуске.");
        var san = OnlyExtension(publicLeaf, SubjectAlternativeName);
        var constraint = new X509BasicConstraintsExtension(OnlyExtension(publicLeaf, "2.5.29.19"), critical: true);
        var use = new X509KeyUsageExtension(OnlyExtension(publicLeaf, "2.5.29.15"), critical: true);
        var purpose = new X509EnhancedKeyUsageExtension(OnlyExtension(publicLeaf, "2.5.29.37"), critical: false);
        if (!ReadNames(san).SequenceEqual(NormalizeNames(names), StringComparer.Ordinal) ||
            constraint.CertificateAuthority || use.KeyUsages != X509KeyUsageFlags.DigitalSignature ||
            purpose.EnhancedKeyUsages.Count != 1 || purpose.EnhancedKeyUsages[0].Value != ServerAuthentication)
            throw new CryptographicException("Сертификат не соответствует профилю TLS службы PNT.");
        ValidateChain(publicLeaf, root, now, issuer, ServerAuthentication);

        using var publicKey = publicLeaf.GetECDsaPublicKey();
        RequireP256(publicKey);
        using var key = PntPkiPrivate.LoadKey(EndpointKeyPath(PntPkiPrivate.DirectoryPath(dataDirectory), profile, publicKey!), allowCreate: false);
        var endpoint = TlsCertificate(publicLeaf, key);
        var chainIssuer = new X509Certificate2(issuer);
        var chainRoot = new X509Certificate2(root);
        try
        {
            return SslStreamCertificateContext.Create(endpoint, new X509Certificate2Collection { chainIssuer, chainRoot }, offline: true);
        }
        catch
        {
            chainRoot.Dispose();
            chainIssuer.Dispose();
            endpoint.Dispose();
            throw;
        }
    }

    static X509Certificate2 TlsCertificate(X509Certificate2 certificate, ECDsa key)
    {
        var withKey = certificate.CopyWithPrivateKey(key);
        if (!OperatingSystem.IsWindows()) return withKey;

        // Schannel needs a key in the Windows key provider. The PKCS#12 never leaves memory.
        using (withKey)
        {
            var pkcs12 = withKey.Export(X509ContentType.Pkcs12);
            try { return X509CertificateLoader.LoadPkcs12(pkcs12, null); }
            finally { CryptographicOperations.ZeroMemory(pkcs12); }
        }
    }

    internal static X509Certificate2 ReadRoot(string pem, string expectedFingerprint)
    {
        var root = X509Certificate2.CreateFromPem(pem);
        try
        {
            ValidateRoot(root, expectedFingerprint, DateTimeOffset.UtcNow);
            return root;
        }
        catch { root.Dispose(); throw; }
    }

    internal static PntPkiLeaf Describe(X509Certificate2 certificate) => new(certificate.ExportCertificatePem(),
        Fingerprint(certificate), certificate.SerialNumber, certificate.NotBefore.ToUniversalTime(), certificate.NotAfter.ToUniversalTime());

    internal static void ValidateRoot(X509Certificate2 root, string expectedFingerprint, DateTimeOffset now)
    {
        if (!SameFingerprint(Fingerprint(root), expectedFingerprint) ||
            !root.SubjectName.RawData.AsSpan().SequenceEqual(root.IssuerName.RawData))
            throw new CryptographicException("Корневой сертификат PNT не совпадает с подтверждённым.");
        ValidateCa(root, pathLength: 1);
        ValidateChain(root, root, now);
    }

    internal static void ValidateIssuer(X509Certificate2 issuer, X509Certificate2 root, DateTimeOffset now)
    {
        ValidateCa(issuer, pathLength: 0);
        ValidateChain(issuer, root, now, expectedLength: 2);
    }

    static void ValidateCa(X509Certificate2 certificate, int pathLength)
    {
        using var key = certificate.GetECDsaPublicKey();
        RequireP256(key);
        var constraint = new X509BasicConstraintsExtension(OnlyExtension(certificate, "2.5.29.19"), critical: true);
        var use = new X509KeyUsageExtension(OnlyExtension(certificate, "2.5.29.15"), critical: true);
        if (!constraint.CertificateAuthority || !constraint.HasPathLengthConstraint ||
            constraint.PathLengthConstraint != pathLength || !use.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign))
            throw new CryptographicException("Сертификат не соответствует профилю ЦС PNT.");
    }

    static void ValidateChain(X509Certificate2 certificate, X509Certificate2 root, DateTimeOffset now,
        X509Certificate2? issuer = null, string? purpose = null, int expectedLength = 1)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.VerificationTime = now.UtcDateTime;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        if (purpose is not null) chain.ChainPolicy.ApplicationPolicy.Add(new Oid(purpose));
        if (issuer is not null)
        {
            chain.ChainPolicy.ExtraStore.Add(issuer);
            expectedLength = 3;
        }
        if (!chain.Build(certificate) || chain.ChainElements.Count != expectedLength ||
            !chain.ChainElements[^1].Certificate.RawData.AsSpan().SequenceEqual(root.RawData) ||
            issuer is not null && !chain.ChainElements[1].Certificate.RawData.AsSpan().SequenceEqual(issuer.RawData))
            throw new CryptographicException("Цепочка сертификатов PNT не прошла проверку.");
    }

    static X509Extension OnlyExtension(X509Certificate2 certificate, string oid)
    {
        var matches = certificate.Extensions.Cast<X509Extension>().Where(extension => extension.Oid?.Value == oid).ToArray();
        return matches.Length == 1 ? matches[0] : throw new CryptographicException("Расширение сертификата отсутствует или повторяется.");
    }

    static X500DistinguishedName ProfileSubject(string nodeId, string profile)
    {
        if (nodeId.Length != 16 || nodeId.Any(ch => !Uri.IsHexDigit(ch)))
            throw new ArgumentException("Некорректный идентификатор узла.");
        var name = $"CN={nodeId.ToLowerInvariant()}";
        return profile switch
        {
            AcpProfile => new(name),
            FtpsProfile => new(name + ", OU=FTPS"),
            _ => throw new ArgumentException("Неизвестный профиль сертификата PNT.", nameof(profile))
        };
    }

    static string EndpointKeyPath(string directory, string profile, ECDsa key) =>
        Path.Combine(directory, profile + "-" + Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo())) + ".key");

    internal static void RequireP256(ECDsa? key)
    {
        if (key?.ExportParameters(false).Curve.Oid.Value != P256)
            throw new CryptographicException("PNT требует ключ ECDSA P-256.");
    }

    static X509Extension BuildSan(IEnumerable<string> names)
    {
        var san = new SubjectAlternativeNameBuilder();
        foreach (var name in NormalizeNames(names))
        {
            if (IPAddress.TryParse(name, out var address)) san.AddIpAddress(address);
            else san.AddDnsName(name);
        }
        return san.Build();
    }

    static string[] ReadNames(X509Extension extension)
    {
        var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);
        var sequence = reader.ReadSequence();
        var values = new List<string>();
        while (sequence.HasData)
        {
            var tag = sequence.PeekTag();
            if (tag == new Asn1Tag(TagClass.ContextSpecific, 2))
                values.Add(sequence.ReadCharacterString(UniversalTagNumber.IA5String, tag));
            else if (tag == new Asn1Tag(TagClass.ContextSpecific, 7))
                values.Add(new IPAddress(sequence.ReadOctetString(tag)).ToString());
            else throw new CryptographicException("Сертификат ACP допускает только DNS-имена и IP-адреса.");
            if (values.Count > MaxNames) throw new CryptographicException("Превышено число имён ACP.");
        }
        reader.ThrowIfNotEmpty();
        var normalized = NormalizeNames(values);
        if (normalized.Length != values.Count) throw new CryptographicException("Имя ACP повторяется.");
        return normalized;
    }
}

internal static class PntPkiPrivate
{
    const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    const UnixFileMode PrivateDirectory = PrivateFile | UnixFileMode.UserExecute;

    internal static string DirectoryPath(string dataDirectory)
    {
        var directory = Path.GetFullPath(Path.Combine(dataDirectory, "pki-private"));
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(directory);
        else Directory.CreateDirectory(directory, PrivateDirectory);
        if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Каталог закрытых ключей PNT должен быть обычным каталогом.");
        if (OperatingSystem.IsWindows()) ProtectWindowsDirectory(directory);
        else if (File.GetUnixFileMode(directory) != PrivateDirectory) File.SetUnixFileMode(directory, PrivateDirectory);
        return directory;
    }

    internal static FileStream Lock(string directory, string name)
    {
        var path = Path.Combine(directory, name);
        RequireOrdinaryFile(path);
        var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = PrivateFile;
        return new FileStream(path, options);
    }

    internal static string? ReadIfExists(string path)
    {
        if (!RequireOrdinaryFile(path)) return null;
        if (OperatingSystem.IsWindows()) ProtectWindowsFile(path);
        else if (File.GetUnixFileMode(path) != PrivateFile) File.SetUnixFileMode(path, PrivateFile);
        using var file = File.OpenRead(path);
        if (file.Length is <= 0 or > 32 * 1024) throw new IOException("Некорректный размер локального файла ЦС PNT.");
        using var reader = new StreamReader(file, Encoding.ASCII, detectEncodingFromByteOrderMarks: false);
        return reader.ReadToEnd();
    }

    internal static ECDsa LoadKey(string path, bool allowCreate)
    {
        var pem = ReadIfExists(path);
        if (pem is null && !allowCreate) throw new IOException("Закрытый ключ PNT отсутствует. Требуется восстановление.");
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            if (pem is not null) key.ImportFromPem(pem);
            else Write(path, key.ExportPkcs8PrivateKeyPem());
            PntPkiCrypto.RequireP256(key);
            return key;
        }
        catch { key.Dispose(); throw; }
    }

    internal static void Write(string path, string pem)
    {
        RequireOrdinaryFile(path);
        var staging = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = PrivateFile;
            using (var file = new FileStream(staging, options))
            {
                file.Write(Encoding.ASCII.GetBytes(pem));
                file.Flush(flushToDisk: true);
            }
            if (OperatingSystem.IsWindows()) ProtectWindowsFile(staging);
            File.Move(staging, path, overwrite: true);
        }
        finally { File.Delete(staging); }
    }

    static bool RequireOrdinaryFile(string path)
    {
        FileAttributes attributes;
        try { attributes = File.GetAttributes(path); }
        catch (FileNotFoundException) { return false; }
        if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
            throw new IOException("Локальные файлы ЦС PNT должны быть обычными файлами.");
        return true;
    }

    [SupportedOSPlatform("windows")]
    static SecurityIdentifier[] KeyIdentities()
    {
        using var current = WindowsIdentity.GetCurrent();
        return new SecurityIdentifier[]
        {
            new(WellKnownSidType.LocalSystemSid, null),
            new(WellKnownSidType.BuiltinAdministratorsSid, null),
            current.User ?? throw new UnauthorizedAccessException("Не удалось определить учётную запись службы PNT.")
        }.Distinct().ToArray();
    }

    [SupportedOSPlatform("windows")]
    static void ProtectWindowsDirectory(string path)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var identity in KeyIdentities())
            security.AddAccessRule(new FileSystemAccessRule(identity, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(path).SetAccessControl(security);
    }

    [SupportedOSPlatform("windows")]
    static void ProtectWindowsFile(string path)
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var identity in KeyIdentities())
            security.AddAccessRule(new FileSystemAccessRule(identity, FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(security);
    }
}
