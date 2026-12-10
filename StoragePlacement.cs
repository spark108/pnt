using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

internal record StoragePlacement(StoragePeerCall Request, Guid Volume);
internal record StoragePlacementProof(StoragePlacement Placement, byte[] Certificate, byte[] Signature);

internal sealed partial class StorageNetwork
{
    internal async Task<bool> HasBlock(string target, Guid area, Guid version, string hash, CancellationToken token, bool stable = false)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(3));
        try { return (await Locate(target, area, version, [hash], budget.Token, stable)).Length == 1; }
        catch (Exception error) when (Unavailable(error, token)) { return false; }
    }

    static byte[] PlacementBytes(StoragePlacement placement) => JsonSerializer.SerializeToUtf8Bytes(placement, App.Json);

    StoragePlacementProof SignPlacement(StoragePeerCall call, StorageReceipt receipt)
    {
        var placement = new StoragePlacement(call, receipt.Volume);
        using var key = identity.GetECDsaPrivateKey() ?? throw new AuthenticationException("Сертификат Storage не поддерживает подпись.");
        return new(placement, identity.RawData, key.SignData(PlacementBytes(placement), HashAlgorithmName.SHA256));
    }

    internal async Task<StoragePlacementProof> PlaceBlock(string target, Guid area, Guid draft, StorageBlockId block, byte[] bytes,
        CancellationToken token, bool retained = false, StoragePriority priority = StoragePriority.Medium)
    {
        using var budget = Budget(token);
        using var connection = await routes.Connect(target, cancellation: budget.Token);
        var kind = retained ? "store-block-retained" : prioritySupport.TryGetValue(target, out var info) && info.Supported ? priority switch
        {
            StoragePriority.High => "store-block-high",
            StoragePriority.Low => "store-block-low",
            _ => "store-block"
        } : "store-block";
        var call = NewCall(target, kind, area, draft, [block.Hash]) with { Length = bytes.Length };
        var task = await SendCall(connection, call, budget.Token);
        var ready = await ReadReply(connection, task, target, "storage-block-ready", budget.Token);
        if (!ready.TryGetInt32(out var size) || size != bytes.Length) throw new IOException("Узел не подтвердил размер блока Storage.");
        await connection.Stream.WriteAsync(bytes, budget.Token);
        await connection.Stream.FlushAsync(budget.Token);
        var response = await ReadReply(connection, task, target, "storage-block-saved", budget.Token);
        var proof = response.Deserialize<StoragePlacementProof>(App.Json);
        if (proof?.Placement is not { Volume: var volume, Request: { } request } || volume == Guid.Empty ||
            !SignedBytes(request).SequenceEqual(SignedBytes(call)) || proof.Certificate is not { Length: > 0 and <= 4096 } ||
            proof.Signature is not { Length: > 0 and <= 256 } || members.Resolve(target) is not { Removed: false } member)
            throw new IOException("Недопустимая квитанция размещения блока Storage.");
        using var certificate = X509CertificateLoader.LoadCertificate(proof.Certificate);
        using var verifier = certificate.GetECDsaPublicKey();
        if (Certificate.Id(certificate) != target || Certificate.Fingerprint(certificate) != member.Cert ||
            verifier?.VerifyData(PlacementBytes(proof.Placement), proof.Signature, HashAlgorithmName.SHA256) != true)
            throw new IOException("Подпись подтверждения Storage не совпадает с сертификатом узла.");
        return proof;
    }
}
