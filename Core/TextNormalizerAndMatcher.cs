using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace GuardianShieldDesktop.Core;

/// <summary>
/// Normalizes text (Arabic diacritics, tatweel, zero-width characters, obfuscation separators) and matches it
/// against the rule database. Rules and input go through the same normalizer, so spelling variants line up.
///
/// Matching modes:
///  - Substring: distinctive terms (site names, Arabic terms of 4+ letters, long Latin/Cyrillic words) match anywhere.
///  - Boundary: short or ambiguous terms (e.g. "sex", "porn", "xxx", Arabic 3-letter words) must stand alone as a
///    whole word, so "essex", "sextant", "analysis", "cocktail" or "step by step" never match.
///    While typing, short boundary terms only fire once a delimiter (space, punctuation) or Enter follows them.
/// </summary>
public sealed class TextNormalizerAndMatcher
{
    private const string ResourceName = "GuardianShieldDesktop.Resources.blacklist_rules.json";

    private static readonly HashSet<string> BoundaryOnlyTerms = new(StringComparer.Ordinal)
    {
        "motherless", "pegging", "bondage", "vibrator", "stripper", "erotic", "topless",
        "playboy", "hooker", "swingers", "salope", "cogiendo", "fetish"
    };

    private static readonly HashSet<string> PrefixRiskTerms = new(StringComparer.Ordinal)
    {
        "pussy", "naked"
    };

    private enum RuleMode
    {
        Substring,
        Boundary
    }

    private sealed class Rule
    {
        public string Text = string.Empty;
        public RuleMode Mode;
        public bool AllowProclitic;
        public bool AllowPlural;
        public bool EndOfTextCounts;
    }

    private sealed class RuleSet
    {
        public Rule[] Rules = Array.Empty<Rule>();
        public string[] Allowlist = Array.Empty<string>();
        public Regex? TldComplete;
        public Regex? TldPartial;
    }

    private readonly object _gate = new();
    private readonly List<string> _baseKeywords = new();
    private readonly List<string> _customKeywords = new();
    private readonly List<string> _domains = new();
    private readonly List<string> _tlds = new();
    private readonly List<string> _allowlist = new();
    private volatile RuleSet _current = new();

    private TextNormalizerAndMatcher()
    {
    }

    public int RuleCount => _current.Rules.Length;

    public static TextNormalizerAndMatcher LoadFromEmbeddedResource(IEnumerable<string>? customKeywords = null)
    {
        var matcher = new TextNormalizerAndMatcher();

        var assembly = Assembly.GetExecutingAssembly();
        using var stream = assembly.GetManifestResourceStream(ResourceName)
                           ?? throw new InvalidOperationException($"Embedded resource not found: {ResourceName}");
        using var doc = JsonDocument.Parse(stream);
        var root = doc.RootElement;

        foreach (var section in new[] { "english_keywords", "arabic_keywords", "franco_and_multilingual_keywords" })
        {
            ReadStrings(root, section, matcher._baseKeywords);
        }

        if (root.TryGetProperty("blocked_domains_and_tlds", out var blocked) && blocked.ValueKind == JsonValueKind.Object)
        {
            ReadStrings(blocked, "domains", matcher._domains);
            ReadStrings(blocked, "tlds", matcher._tlds);
        }

        ReadStrings(root, "allowlist_phrases", matcher._allowlist);

        if (customKeywords != null)
        {
            matcher._customKeywords.AddRange(customKeywords.Where(k => !string.IsNullOrWhiteSpace(k)));
        }

        matcher.Rebuild();
        return matcher;
    }

    private static void ReadStrings(JsonElement parent, string property, List<string> target)
    {
        if (!parent.TryGetProperty(property, out var array) || array.ValueKind != JsonValueKind.Array) return;
        foreach (var element in array.EnumerateArray())
        {
            string? value = element.GetString();
            if (!string.IsNullOrWhiteSpace(value)) target.Add(value);
        }
    }

    public void AddKeyword(string keyword)
    {
        if (string.IsNullOrWhiteSpace(keyword)) return;
        lock (_gate)
        {
            if (_customKeywords.Any(k => string.Equals(k, keyword, StringComparison.OrdinalIgnoreCase))) return;
            _customKeywords.Add(keyword.Trim());
            Rebuild();
        }
    }

    public void ReplaceCustomKeywords(IEnumerable<string> keywords)
    {
        lock (_gate)
        {
            _customKeywords.Clear();
            _customKeywords.AddRange(keywords.Where(k => !string.IsNullOrWhiteSpace(k)));
            Rebuild();
        }
    }

    private void Rebuild()
    {
        var rules = new Dictionary<string, Rule>(StringComparer.Ordinal);
        foreach (var raw in _baseKeywords.Concat(_customKeywords).Concat(_domains))
        {
            Rule? rule = BuildRule(raw);
            if (rule != null && !rules.ContainsKey(rule.Text))
            {
                rules[rule.Text] = rule;
            }
        }

        string[] allow = _allowlist.Select(a => Normalize(a)).Where(a => a.Length > 0).Distinct().ToArray();

        string[] tldNames = _tlds
            .Select(t => new string(t.ToLowerInvariant().Where(char.IsLetter).ToArray()))
            .Where(t => t.Length > 0)
            .Distinct()
            .ToArray();

        Regex? complete = null;
        Regex? partial = null;
        if (tldNames.Length > 0)
        {
            string alternation = string.Join("|", tldNames.Select(Regex.Escape));
            complete = new Regex(
                $@"(?<=[\p{{L}}\p{{N}}-])\.(?:{alternation})(?![\p{{L}}\p{{N}}])",
                RegexOptions.CultureInvariant | RegexOptions.Compiled);
            partial = new Regex(
                $@"(?<=[\p{{L}}\p{{N}}-])\.(?:{alternation})(?=[^\p{{L}}\p{{N}}])",
                RegexOptions.CultureInvariant | RegexOptions.Compiled);
        }

        _current = new RuleSet
        {
            Rules = rules.Values.ToArray(),
            Allowlist = allow,
            TldComplete = complete,
            TldPartial = partial
        };
    }

    private static Rule? BuildRule(string raw)
    {
        string n = Normalize(raw);
        if (n.Length < 2) return null;

        bool arabic = n.Any(c => c >= '\u0600' && c <= '\u06FF');
        bool phrase = n.IndexOf(' ') >= 0;
        int letters = n.Count(char.IsLetterOrDigit);

        var rule = new Rule { Text = n };

        if (arabic)
        {
            if (letters >= 4)
            {
                rule.Mode = RuleMode.Substring;
            }
            else
            {
                rule.Mode = RuleMode.Boundary;
                rule.AllowProclitic = true;
                rule.EndOfTextCounts = false;
            }
        }
        else if (!phrase && letters >= 6 && !BoundaryOnlyTerms.Contains(n))
        {
            rule.Mode = RuleMode.Substring;
        }
        else
        {
            rule.Mode = RuleMode.Boundary;
            rule.AllowPlural = !phrase;
            rule.EndOfTextCounts = phrase || (letters >= 5 && !PrefixRiskTerms.Contains(n));
        }

        return rule;
    }

    /// <summary>
    /// Normalizes text for matching: lower-case, no diacritics/tatweel/zero-width characters, unified Arabic letter
    /// forms, separators turned into single spaces, and spaced-out letters ("s.e.x", "س ك س") rejoined.
    /// </summary>
    public static string Normalize(string? input)
    {
        return NormalizeCore(input, true);
    }

    private static string NormalizeCore(string? input, bool separatorsToSpace)
    {
        if (string.IsNullOrEmpty(input)) return string.Empty;

        string decomposed;
        try
        {
            decomposed = input.Normalize(NormalizationForm.FormKD);
        }
        catch (ArgumentException)
        {
            decomposed = input;
        }

        var sb = new StringBuilder(decomposed.Length);
        foreach (char raw in decomposed)
        {
            UnicodeCategory category = char.GetUnicodeCategory(raw);
            if (category == UnicodeCategory.NonSpacingMark || category == UnicodeCategory.EnclosingMark) continue;
            if (raw == '\u0640' || IsInvisible(raw)) continue;

            char c = MapLetter(raw);
            if (separatorsToSpace)
            {
                sb.Append(char.IsLetterOrDigit(c) ? c : ' ');
            }
            else
            {
                sb.Append(char.IsWhiteSpace(c) ? ' ' : c);
            }
        }

        string result = sb.ToString();
        return separatorsToSpace ? MergeSingleLetterRuns(CollapseSpaces(result)) : result;
    }

    private static char MapLetter(char c)
    {
        c = char.ToLowerInvariant(c);
        switch (c)
        {
            case '\u0623': // أ
            case '\u0625': // إ
            case '\u0622': // آ
            case '\u0671': // ٱ
                return '\u0627'; // ا
            case '\u0629': // ة
                return '\u0647'; // ه
            case '\u0649': // ى
            case '\u06CC': // Persian yeh
                return '\u064A'; // ي
            case '\u06A9': // Persian kaf
                return '\u0643'; // ك
        }

        if (c >= '\u0660' && c <= '\u0669') return (char)('0' + (c - '\u0660'));
        if (c >= '\u06F0' && c <= '\u06F9') return (char)('0' + (c - '\u06F0'));
        return c;
    }

    private static bool IsInvisible(char c)
    {
        return (c >= '\u200B' && c <= '\u200F')
               || (c >= '\u202A' && c <= '\u202E')
               || (c >= '\u2060' && c <= '\u2064')
               || (c >= '\u2066' && c <= '\u2069')
               || c == '\uFEFF' || c == '\u00AD' || c == '\u180E' || c == '\u061C';
    }

    private static string CollapseSpaces(string value)
    {
        return string.Join(' ', value.Split(' ', StringSplitOptions.RemoveEmptyEntries));
    }

    private static string MergeSingleLetterRuns(string spaced)
    {
        if (spaced.Length == 0) return spaced;

        string[] tokens = spaced.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var output = new List<string>(tokens.Length);
        int i = 0;
        while (i < tokens.Length)
        {
            if (IsSingleLetter(tokens[i]))
            {
                int j = i;
                while (j < tokens.Length && IsSingleLetter(tokens[j])) j++;

                if (j - i >= 3)
                {
                    output.Add(string.Concat(tokens.Skip(i).Take(j - i)));
                }
                else
                {
                    for (int k = i; k < j; k++) output.Add(tokens[k]);
                }
                i = j;
            }
            else
            {
                output.Add(tokens[i]);
                i++;
            }
        }

        return string.Join(' ', output);
    }

    private static bool IsSingleLetter(string token)
    {
        return token.Length == 1 && char.IsLetter(token[0]);
    }

    private static string SafeUnescape(string text)
    {
        if (text.IndexOf('%') < 0) return text;
        try
        {
            return Uri.UnescapeDataString(text);
        }
        catch (Exception)
        {
            return text;
        }
    }

    private static string MaskAllowlist(string text, string[] allowlist)
    {
        foreach (string phrase in allowlist)
        {
            if (text.IndexOf(phrase, StringComparison.Ordinal) >= 0)
            {
                text = text.Replace(phrase, new string(' ', phrase.Length), StringComparison.Ordinal);
            }
        }
        return text;
    }

    /// <summary>
    /// Returns true when the text contains a blocked term. <paramref name="isComplete"/> is true when the text is a
    /// finished string (Enter pressed, page title, displayed URL) and false while the user is still typing.
    /// </summary>
    public bool TryMatch(string? rawText, bool isComplete, out string matchedRule)
    {
        matchedRule = string.Empty;
        if (string.IsNullOrWhiteSpace(rawText)) return false;

        RuleSet set = _current;
        string text = SafeUnescape(rawText);

        Regex? tld = isComplete ? set.TldComplete : set.TldPartial;
        if (tld != null && tld.IsMatch(NormalizeCore(text, false)))
        {
            matchedRule = "tld";
            return true;
        }

        string spaced = Normalize(text);
        if (spaced.Length == 0) return false;
        spaced = MaskAllowlist(spaced, set.Allowlist);

        // Normalization collapses trailing spaces, so remember whether the raw text ended with a delimiter:
        // typing "sex" + Space finishes the word even though no Enter was pressed.
        bool wordFinished = isComplete || EndsWithDelimiter(text);

        foreach (Rule rule in set.Rules)
        {
            bool hit = rule.Mode == RuleMode.Substring
                ? spaced.Contains(rule.Text, StringComparison.Ordinal)
                : ContainsBounded(spaced, rule, wordFinished);

            if (hit)
            {
                matchedRule = rule.Text;
                return true;
            }
        }

        return false;
    }

    private static bool EndsWithDelimiter(string text)
    {
        for (int i = text.Length - 1; i >= 0; i--)
        {
            char c = text[i];
            UnicodeCategory category = char.GetUnicodeCategory(c);
            if (category == UnicodeCategory.NonSpacingMark || category == UnicodeCategory.EnclosingMark || c == '\u0640' || IsInvisible(c))
            {
                continue;
            }
            return !char.IsLetterOrDigit(c);
        }
        return false;
    }

    private static bool ContainsBounded(string text, Rule rule, bool isComplete)
    {
        int from = 0;
        while (from <= text.Length - rule.Text.Length)
        {
            int index = text.IndexOf(rule.Text, from, StringComparison.Ordinal);
            if (index < 0) return false;

            int end = index + rule.Text.Length;
            if (StartOk(text, index, rule) && EndOk(text, end, rule, isComplete)) return true;

            from = index + 1;
        }
        return false;
    }

    private static bool StartOk(string text, int index, Rule rule)
    {
        if (index == 0 || !char.IsLetterOrDigit(text[index - 1])) return true;
        if (!rule.AllowProclitic) return false;

        char previous = text[index - 1];
        if ("\u0648\u0628\u0644\u0641\u0643".IndexOf(previous) >= 0 &&
            (index == 1 || !char.IsLetterOrDigit(text[index - 2])))
        {
            return true;
        }

        if (index >= 2 && text[index - 2] == '\u0627' && text[index - 1] == '\u0644' &&
            (index == 2 || !char.IsLetterOrDigit(text[index - 3])))
        {
            return true;
        }

        return false;
    }

    private static bool EndOk(string text, int end, Rule rule, bool isComplete)
    {
        if (end >= text.Length) return isComplete || rule.EndOfTextCounts;
        if (!char.IsLetterOrDigit(text[end])) return true;

        if (rule.AllowPlural && text[end] == 's')
        {
            int after = end + 1;
            if (after >= text.Length) return isComplete || rule.EndOfTextCounts;
            return !char.IsLetterOrDigit(text[after]);
        }

        return false;
    }
}
