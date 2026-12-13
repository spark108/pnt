using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Pnt;

internal sealed record PntPkiRevocation(string Serial, DateTimeOffset RevokedAt, X509RevocationReason? Reason = null);

internal sealed record PntPkiCrlInfo(string Pem, DateTimeOffset ThisUpdate, DateTimeOffset NextUpdate, long? Number,
    PntPkiRevocation[] Revocations)
{
    internal bool Contains(string serial, DateTimeOffset now)
    {
        var normalized = PntPkiCrl.NormalizeSerial(serial);
        return Revocations.Any(item => item.RevokedAt <= now && item.Serial == normalized);
    }
}

internal sealed partial class PntPkiAuthority
{
    internal static PntPkiAuthority ReissueIntermediate(string existingAuthorityDirectory, string newAuthorityDirectory,
        string expectedRootFingerprint)
    {
        var source = PntPkiPrivate.DirectoryPath(existingAuthorityDirectory);
        var destination = PntPkiPrivate.DirectoryPath(newAuthorityDirectory);
        if (string.Equals(source, destination, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            throw new ArgumentException("Для замены выпускающего ЦС требуется отдельный локальный каталог.");
        using (PntPkiPrivate.Lock(source, "authority.lock"))
        using (PntPkiPrivate.Lock(destination, "authority.lock"))
        using (var verified = Load(source, "root-ca", expectedRootFingerprint, _ =>
                   throw new IOException("Для замены издателя требуется восстановить прежний корневой ключ ЦС.")))
        {
            PntPkiCrypto.ValidateRoot(verified, expectedRootFingerprint, DateTimeOffset.UtcNow);
            var rootKey = Path.Combine(destination, "root-ca.key");
            var rootCertificate = Path.Combine(destination, "root-ca.crt");
            var savedKey = PntPkiPrivate.ReadIfExists(rootKey);
            var savedCertificate = PntPkiPrivate.ReadIfExists(rootCertificate);
            if (savedKey is null)
            {
                if (savedCertificate is not null)
                    throw new IOException("В подготовленном поколении ЦС отсутствует закрытый корневой ключ.");
                using var root = verified.GetECDsaPrivateKey() ?? throw new CryptographicException("Корневой ключ ЦС недоступен.");
                PntPkiPrivate.Write(rootKey, root.ExportPkcs8PrivateKeyPem());
            }
            else
            {
                using var saved = PntPkiPrivate.LoadKey(rootKey, allowCreate: false);
                using var key = verified.GetECDsaPublicKey() ?? throw new CryptographicException("Корневой ключ ЦС недоступен.");
                if (!saved.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo()))
                    throw new CryptographicException("Подготовленное поколение содержит другой корневой ключ.");
            }
            if (savedCertificate is null) PntPkiPrivate.Write(rootCertificate, verified.ExportCertificatePem());
            else using (PntPkiCrypto.ReadRoot(savedCertificate, expectedRootFingerprint)) { }
        }
        return Open(newAuthorityDirectory, expectedRootFingerprint);
    }

    internal string BuildIssuerCrl(IEnumerable<PntPkiRevocation> revoked, long number, DateTimeOffset now,
        DateTimeOffset? nextUpdate = null)
    {
        PntPkiCrypto.ValidateIssuer(issuer, root, now);
        var expiry = Earlier(nextUpdate ?? now.AddDays(7), issuer.NotAfter.ToUniversalTime());
        if (number < 0 || expiry <= now) throw new ArgumentException("Недопустимый номер или срок действия списка отзыва.");
        var builder = new CertificateRevocationListBuilder();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in revoked)
        {
            var serial = PntPkiCrl.NormalizeSerial(entry.Serial);
            if (!seen.Add(serial) || entry.RevokedAt > now || entry.Reason == X509RevocationReason.RemoveFromCrl)
                throw new CryptographicException("Недопустимая запись в списке отзыва ЦС PNT.");
            var bytes = Convert.FromHexString(serial);
            if ((bytes[0] & 0x80) != 0) bytes = [0, .. bytes];
            builder.AddEntry(bytes, entry.RevokedAt, entry.Reason);
        }
        using var key = issuer.GetECDsaPrivateKey() ?? throw new CryptographicException("Ключ выпускающего ЦС недоступен.");
        var identifier = X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false);
        var data = builder.Build(issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(key), number, expiry,
            HashAlgorithmName.SHA256, identifier, now);
        return PemEncoding.WriteString(PntPkiCrl.Label, data);
    }
}

internal static class PntPkiCrl
{
    internal const string Label = "X509 CRL";
    const int MaximumSize = 512 * 1024;
    const string CrlNumber = "2.5.29.20";
    const string ReasonCode = "2.5.29.21";
    const string AuthorityKeyIdentifier = "2.5.29.35";
    static readonly Asn1Tag Extensions = new(TagClass.ContextSpecific, 0, isConstructed: true);

    internal static PntPkiCrlInfo VerifyIssuerRevocation(byte[] crl, string rootPem, string expectedRootFingerprint,
        string issuerPem, DateTimeOffset now)
    {
        using var root = X509Certificate2.CreateFromPem(rootPem);
        PntPkiCrypto.ValidateRoot(root, expectedRootFingerprint, now);
        using var issuer = X509Certificate2.CreateFromPem(issuerPem);
        PntPkiCrypto.ValidateIssuer(issuer, root, now);
        var parsed = Verify(crl, root, now);
        if (!parsed.Contains(issuer.SerialNumber, now))
            throw new CryptographicException("Список отзыва не содержит действующий выпускающий сертификат PNT.");
        return parsed;
    }

    internal static PntPkiCrlInfo Verify(byte[] input, X509Certificate2 signer, DateTimeOffset now)
    {
        var usage = signer.Extensions["2.5.29.15"];
        if (usage is null || !new X509KeyUsageExtension(usage, usage.Critical).KeyUsages.HasFlag(X509KeyUsageFlags.CrlSign))
            throw new CryptographicException("Сертификат издателя не разрешает подпись списков отзыва.");
        var der = ReadDer(input);
        try
        {
            var reader = new AsnReader(der, AsnEncodingRules.DER);
            var envelope = reader.ReadSequence();
            var signedData = envelope.ReadEncodedValue();
            var algorithm = envelope.ReadEncodedValue();
            var signature = envelope.ReadBitString(out var unusedBits);
            envelope.ThrowIfNotEmpty();
            reader.ThrowIfNotEmpty();
            using var key = signer.GetECDsaPublicKey();
            if (unusedBits != 0 || key is null ||
                !key.VerifyData(signedData.Span, signature, ReadAlgorithm(algorithm), DSASignatureFormat.Rfc3279DerSequence))
                throw new CryptographicException("Подпись списка отзыва ЦС PNT не подтверждена.");

            var tbsReader = new AsnReader(signedData, AsnEncodingRules.DER);
            var tbs = tbsReader.ReadSequence();
            var version = 0;
            if (tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Integer) && (!tbs.TryReadInt32(out version) || version != 1))
                throw new CryptographicException("Неподдерживаемая версия списка отзыва.");
            if (!tbs.ReadEncodedValue().Span.SequenceEqual(algorithm.Span) ||
                !tbs.ReadEncodedValue().Span.SequenceEqual(signer.SubjectName.RawData))
                throw new CryptographicException("Издатель или алгоритм списка отзыва не совпадает с подтверждённым.");
            var thisUpdate = ReadTime(tbs);
            var nextUpdate = ReadTime(tbs);
            if (thisUpdate > now.AddMinutes(5) || nextUpdate <= now || thisUpdate >= nextUpdate)
                throw new CryptographicException("Список отзыва ЦС PNT недействителен по времени.");
            var entries = tbs.HasData && tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence)
                ? ReadEntries(tbs.ReadSequence(), version, thisUpdate)
                : [];
            long? number = null;
            if (tbs.HasData)
            {
                if (version != 1) throw new CryptographicException("Расширения допустимы только в CRL версии 2.");
                var explicitExtensions = tbs.ReadSequence(Extensions);
                foreach (var item in ReadExtensions(explicitExtensions.ReadSequence()))
                {
                    switch (item.Oid)
                    {
                        case CrlNumber:
                            var value = new AsnReader(item.Value, AsnEncodingRules.DER);
                            if (!value.TryReadInt64(out var current) || current < 0)
                                throw new CryptographicException("Недопустимый номер списка отзыва.");
                            value.ThrowIfNotEmpty();
                            number = current;
                            break;
                        case AuthorityKeyIdentifier:
                            ValidateIdentifier(item.Value, signer);
                            break;
                        case "2.5.29.27": // deltaCRLIndicator
                        case "2.5.29.28": // issuingDistributionPoint
                            throw new CryptographicException("PNT требует полный прямой список отзыва ЦС.");
                        default:
                            RejectCritical(item);
                            break;
                    }
                }
                explicitExtensions.ThrowIfNotEmpty();
            }
            tbs.ThrowIfNotEmpty();
            tbsReader.ThrowIfNotEmpty();
            return new(PemEncoding.WriteString(Label, der), thisUpdate, nextUpdate, number, entries);
        }
        catch (AsnContentException error)
        { throw new CryptographicException("Повреждён список отзыва сертификатов ЦС PNT.", error); }
    }

    internal static string NormalizeSerial(string serial)
    {
        if (serial.Length is < 2 or > 42 || serial.Length % 2 != 0 || !serial.All(Uri.IsHexDigit))
            throw new CryptographicException("Недопустимый серийный номер сертификата.");
        var canonical = serial.TrimStart('0').ToLowerInvariant();
        if (canonical.Length is 0 or > 40) throw new CryptographicException("Недопустимый серийный номер сертификата.");
        return canonical.Length % 2 == 0 ? canonical : "0" + canonical;
    }

    static byte[] ReadDer(byte[] input)
    {
        if (input.Length is 0 or > MaximumSize) throw new CryptographicException("Недопустимый размер списка отзыва.");
        if (input[0] == 0x30) return input;
        var pem = Encoding.ASCII.GetString(input).AsSpan();
        if (!PemEncoding.TryFind(pem, out var fields) || !pem[fields.Label].SequenceEqual(Label) ||
            !pem[..fields.Location.Start].Trim().IsEmpty || !pem[fields.Location.End..].Trim().IsEmpty)
            throw new CryptographicException("Требуется один список отзыва в формате PEM или DER.");
        return Convert.FromBase64String(pem[fields.Base64Data].ToString());
    }

    static HashAlgorithmName ReadAlgorithm(ReadOnlyMemory<byte> value)
    {
        var reader = new AsnReader(value, AsnEncodingRules.DER);
        var sequence = reader.ReadSequence();
        var hash = sequence.ReadObjectIdentifier() switch
        {
            "1.2.840.10045.4.3.2" => HashAlgorithmName.SHA256,
            "1.2.840.10045.4.3.3" => HashAlgorithmName.SHA384,
            "1.2.840.10045.4.3.4" => HashAlgorithmName.SHA512,
            _ => throw new CryptographicException("Неподдерживаемый алгоритм подписи списка отзыва.")
        };
        sequence.ThrowIfNotEmpty();
        reader.ThrowIfNotEmpty();
        return hash;
    }

    static DateTimeOffset ReadTime(AsnReader reader) =>
        reader.PeekTag().HasSameClassAndValue(new Asn1Tag(UniversalTagNumber.UtcTime))
            ? reader.ReadUtcTime() : reader.ReadGeneralizedTime();

    static PntPkiRevocation[] ReadEntries(AsnReader list, int version, DateTimeOffset thisUpdate)
    {
        var entries = new List<PntPkiRevocation>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (list.HasData)
        {
            var entry = list.ReadSequence();
            var bytes = entry.ReadIntegerBytes().Span;
            if ((bytes[0] & 0x80) != 0) throw new CryptographicException("Недопустимый серийный номер сертификата.");
            var serial = NormalizeSerial(Convert.ToHexString(bytes));
            var date = ReadTime(entry);
            if (!seen.Add(serial) || date > thisUpdate)
                throw new CryptographicException("Недопустимая запись в списке отзыва ЦС PNT.");
            X509RevocationReason? reason = null;
            if (entry.HasData)
            {
                if (version != 1) throw new CryptographicException("Расширения допустимы только в CRL версии 2.");
                foreach (var item in ReadExtensions(entry.ReadSequence()))
                {
                    if (item.Oid == "2.5.29.29") throw new CryptographicException("Непрямые списки отзыва PNT не поддерживаются.");
                    if (item.Oid != ReasonCode) { RejectCritical(item); continue; }
                    var value = new AsnReader(item.Value, AsnEncodingRules.DER);
                    var code = value.ReadEnumeratedValue<X509RevocationReason>();
                    value.ThrowIfNotEmpty();
                    if (!Enum.IsDefined(code) || code == X509RevocationReason.RemoveFromCrl)
                        throw new CryptographicException("Недопустимая причина отзыва.");
                    reason = code;
                }
            }
            entry.ThrowIfNotEmpty();
            entries.Add(new(serial, date, reason));
        }
        return entries.ToArray();
    }

    static IEnumerable<(string Oid, bool Critical, byte[] Value)> ReadExtensions(AsnReader extensions)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (extensions.HasData)
        {
            var item = extensions.ReadSequence();
            var oid = item.ReadObjectIdentifier();
            if (!seen.Add(oid)) throw new CryptographicException("Расширение списка отзыва повторяется.");
            var critical = item.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) && item.ReadBoolean();
            var data = item.ReadOctetString();
            item.ThrowIfNotEmpty();
            yield return (oid, critical, data);
        }
    }

    static void RejectCritical((string Oid, bool Critical, byte[] Value) item)
    {
        if (item.Critical) throw new CryptographicException("Список отзыва содержит неподдерживаемое критическое расширение.");
    }

    static void ValidateIdentifier(byte[] value, X509Certificate2 signer)
    {
        var actual = new X509AuthorityKeyIdentifierExtension(value, critical: false);
        if (actual.KeyIdentifier is not { } key) return;
        var expected = X509AuthorityKeyIdentifierExtension.CreateFromCertificate(signer, true, false);
        if (expected.KeyIdentifier is not { } signerKey || !key.Span.SequenceEqual(signerKey.Span))
            throw new CryptographicException("Ключ издателя списка отзыва не подтверждён.");
    }
}
