using System.Text.Json;

namespace Pnt.Pki;

internal sealed partial class PkiService
{
    sealed record PkiNameRule(string Node, string Profile, string[] Names);

    PkiNameRule[] ReadNameRules()
    {
        var path = Path.Combine(PntPkiPrivate.DirectoryPath(dataDirectory), "names.json");
        var json = PntPkiPrivate.ReadIfExists(path);
        if (json is null) return [];
        var rules = JsonSerializer.Deserialize<PkiNameRule[]>(json, App.Json) ?? throw new InvalidDataException("Пустой список имён ЦС PNT.");
        if (rules.Length > 2000 || rules.Any(rule => rule is null || !IsId(rule.Node, 16) || !Profiles.Contains(rule.Profile) ||
            rule.Names is not { Length: > 0 and <= 7 } || rule.Names.Any(string.IsNullOrWhiteSpace)) ||
            rules.DistinctBy(rule => (rule.Node, rule.Profile)).Count() != rules.Length)
            throw new InvalidDataException("Некорректная политика имён сертификатов ЦС PNT.");
        return rules.OrderBy(rule => rule.Node, StringComparer.Ordinal).ThenBy(rule => rule.Profile, StringComparer.Ordinal)
            .Select(rule => rule with { Names = PntPkiCrypto.NormalizeNames(rule.Names) }).ToArray();
    }

    static bool SameNameRules(PkiNameRule[] first, PkiNameRule[] second) => first.Length == second.Length &&
        first.Zip(second).All(pair => pair.First.Node == pair.Second.Node && pair.First.Profile == pair.Second.Profile &&
            pair.First.Names.SequenceEqual(pair.Second.Names, StringComparer.Ordinal));
}
