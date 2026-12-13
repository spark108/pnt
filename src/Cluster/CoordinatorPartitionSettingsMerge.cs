using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Core;
using Pnt.Update;

namespace Pnt.Cluster;

internal static partial class CoordinatorState
{
    internal static CoordinatorPartitionSettingsReceipt MergePartitionSettings(Store db, X509Certificate2 identity, Guid revision,
        CoordinatorPartitionSettingsJournal journal)
    {
        if (!CoordinatorPartitionSettings.Verify(db, journal)) throw new UnauthorizedAccessException("Не подтверждён журнал настроек связной части PNT.");
        var view = journal.Proof.Observation;
        var digest = CoordinatorPartitionSettings.Digest(journal);
        var key = $"coordinator:partition-settings-result:{view.Candidate}:{view.Id:N}";
        return db.ChangeCoordinatorMembership(tx =>
        {
            var local = RequireChange(db, identity, revision, tx.State);
            var current = local.State.Configuration;
            if (!CoordinatorRolloutRuntime.CanRecoverCoordinator(db) || !CoordinatorPartitionSettings.Verify(db, journal))
                throw new IOException("Сверка временных настроек PNT недоступна.");
            if (tx.ReadMetadata(key) is { } raw)
            {
                var old = JsonSerializer.Deserialize<CoordinatorPartitionSettingsReceipt>(raw, App.Json);
                if (old?.Digest != digest) throw new UnauthorizedAccessException("Снимок разделения уже закрыт с другим журналом настроек.");
                return old with { Coordinator = current.Coordinator };
            }

            var baseValues = CoordinatorClusterSettings.Materialize(journal.Proof.Baseline).ToDictionary(CoordinatorClusterSettings.Key);
            var liveValues = CoordinatorClusterSettings.Materialize(local.State).ToDictionary(CoordinatorClusterSettings.Key);
            var edits = new List<CoordinatorSettingEdit>();
            var tickets = new List<CoordinatorTicketEvidence>();
            var targets = journal.Requests.SelectMany(request => request.Edits).Select(edit => edit.Setting)
                .GroupBy(CoordinatorClusterSettings.Key).Select(group => group.Last())
                .OrderBy(item => item.Kind, StringComparer.Ordinal).ThenBy(item => item.Key, StringComparer.Ordinal);
            foreach (var target in targets)
            {
                var resource = CoordinatorClusterSettings.Key(target);
                var previous = baseValues.GetValueOrDefault(resource);
                var actual = liveValues.GetValueOrDefault(resource);
                var expected = previous is null ? null : CoordinatorClusterSettings.Digest(previous);
                var actualHash = actual is null ? null : CoordinatorClusterSettings.Digest(actual);
                var desired = CoordinatorClusterSettings.Digest(target);
                var subject = target.Key.Length == 0 ? target.Kind : $"{target.Kind}/{target.Key}";
                var evidence = new CoordinatorTicketEvidence("settings", view.Id.ToString("N"), subject, "applied", expected, desired, actualHash);
                if (actualHash == desired)
                {
                    tickets.Add(evidence with { Code = "already-applied" });
                    continue;
                }
                var edit = new CoordinatorSettingEdit(actualHash, target);
                var proposed = new Dictionary<(string, string), CoordinatorSetting>(liveValues);
                if (actualHash != expected || !CoordinatorClusterSettings.Fold(new(Guid.NewGuid(), current.Coordinator, null, [edit]), proposed))
                    tickets.Add(evidence with { Code = "configuration-conflict" });
                else
                {
                    liveValues = proposed;
                    edits.Add(edit);
                    tickets.Add(evidence with { Outcome = desired });
                }
            }

            var authority = local.State;
            foreach (var batch in edits.Chunk(CoordinatorClusterSettings.MaxEdits))
            {
                if (authority.Configuration.Sequence >= 2 + MaximumAuthoritySteps) throw new IOException("Достигнут предел подписанных изменений PNT.");
                var change = new CoordinatorSettingsChange(Guid.NewGuid(), current.Coordinator, null, batch);
                var next = BuildSettingsStep(authority.Configuration, Guid.NewGuid(), change) ?? throw new InvalidOperationException("Настройки PNT не согласованы.");
                authority = Sign(next, identity, settings: change) with { Authority = AdvanceProof(authority, null, settings: change) };
            }
            CoordinatorTickets.RecordAll(tx.ReadMetadata, tx.WriteMetadata, db, identity, current,
                tickets.Select(value => (value, value.Code != "configuration-conflict")));
            if (edits.Count != 0)
            {
                CoordinatorClusterSettings.CheckWireSize(authority);
                tx.ApplyClusterSettings(liveValues.Values);
                tx.SetState(Serialize(local with { State = authority }));
            }
            var receipt = new CoordinatorPartitionSettingsReceipt(view.Id, digest, authority.Configuration.Revision, current.Coordinator);
            tx.WriteMetadata(key, receipt);
            return receipt;
        });
    }
}
