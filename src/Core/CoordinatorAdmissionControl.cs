using Pnt.Cluster;
using Pnt.Transport;

namespace Pnt.Core;

internal static class CoordinatorAdmissionControl
{
    internal const string ConfigureRequest = "local-coordinator-enrollment-configure";
    internal const string AcceptRequest = "local-coordinator-enrollment-accept";
    internal const string RejectRequest = "local-coordinator-enrollment-reject";
}

sealed partial class Service
{
    Message ManageEnrollment(Message request)
    {
        try
        {
            if (Storage?.HasLocalAuthority(request.Secret) != true)
                throw new UnauthorizedAccessException("Подписанный приём требует локальных прав администратора PNT.");
            if (request.Type == CoordinatorAdmissionControl.ConfigureRequest)
            {
                if (request.Target is not { } host || request.Cert is not { } pin)
                    throw new ArgumentException("Укажите IPv4 координатора и полный SHA-256 его сертификата.");
                CoordinatorEnrollment.Configure(db, host, pin);
                return new Message(request.Type);
            }

            if (Migration?.Current?.Configuration is not { Mode: CoordinatorState.Ready } authority ||
                !Migration.SystemWrites || Rollout?.ReadOnly == true)
                throw new UnauthorizedAccessException("Заявку подписанного приёма обрабатывает действующий координатор вне аудита.");
            if (request.Target is not { Length: 16 } candidate || !candidate.All(char.IsAsciiHexDigitLower))
                throw new ArgumentException("Укажите точный ID кандидата PNT.");
            if (request.Type == CoordinatorAdmissionControl.RejectRequest)
            {
                CoordinatorEnrollment.Reject(db, cert, candidate);
                return new Message(request.Type);
            }
            if (request.Cert is not { Length: 64 } fingerprint || !fingerprint.All(char.IsAsciiHexDigitUpper))
                throw new ArgumentException("Укажите полный SHA-256 сертификата кандидата.");

            var pending = db.JoinRequests().FirstOrDefault(entry => entry.Id == candidate && entry.Cert == fingerprint);
            if (pending?.EnrollmentNonce is not { } nonce)
            {
                if (Migration.Current?.Authority is { } proof &&
                    (proof.Admission?.Node is { } admitted && admitted.Id == candidate && admitted.Cert == fingerprint ||
                     proof.Steps.Any(step => step.Admission?.Node is { } previous && previous.Id == candidate && previous.Cert == fingerprint)) &&
                    db.Resolve(candidate) is not null)
                    return new Message(request.Type);
                throw new ArgumentException("Подписанная заявка от этого сертификата не найдена.");
            }

            CoordinatorState.AdmitMember(db, cert, authority.Revision, candidate, fingerprint, nonce);
            Migration.Refresh();
            return new Message(request.Type);
        }
        catch (Exception error) when (error is IOException or ArgumentException or InvalidOperationException or UnauthorizedAccessException)
        { return new Message(request.Type, Error: error.GetBaseException().Message); }
    }
}
