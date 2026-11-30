#!/usr/bin/env python3
from pathlib import Path
import re
import sys

repo_root = Path(__file__).resolve().parent.parent
in_file = repo_root / "translations.tr"
out_h = repo_root / "translations.h"
out_c = repo_root / "translations.c"

languages = {}
entries = {}


def escape_c_string(value):
    return value.replace("\\", "\\\\").replace('"', '\\"')


def fail(line_number, message):
    print(f"line {line_number} ERROR: {message}")
    import sys

    sys.exit(1)


def html_escape_translation(value, line_number):
    for ch in value:
        if ch == '"':
            fail(
                line_number,
                "a translation must not contain a double quote "
                '("), use typographic quotes such as “ ” or « »',
            )
        if ch == "\\":
            fail(line_number, "a translation must not contain a backslash")
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            fail(
                line_number,
                f"a translation must not contain control character U+{ord(ch):04X}",
            )
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("'", "&#39;")
    )


def c_string(value):
    return '"' + escape_c_string(value) + '"'


def blk_literal(value):
    literal = c_string(value)
    return "{ .data = (uint8_t *)" + literal + ", .size = sizeof(" + literal + ") - 1 }"


def wl(out, line=""):
    out.write(line)
    out.write("\n")


entry_key = ""
entry = ""

lc = 0
for raw_line in in_file.open(encoding="utf-8"):
    line = raw_line.rstrip("\n")
    lc += 1  # noqa: SIM113
    if len(line) > 0 and line[0] == "@":
        entry_key = line[1:]
        entry = entry_key
        ok = bool(re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", entry_key))
        if not ok:
            fail(
                lc,
                f"allowed only alphabetical symbols and underscore, got '{entry_key}'",
            )
        if entry in entries:
            fail(lc, f"key '{entry_key}' is defined twice")
        entries[entry] = []
    elif len(line) > 4 and line[2:4] == ": ":
        lang = line[0:2]
        # the language becomes a C identifier and is matched against the
        # first two bytes of Accept-Language: ASCII only
        if not re.fullmatch(r"[a-z]{2}", lang):
            fail(lc, f"expected a two-letter lowercase language, got '{lang}'")
        if not entry:
            fail(lc, "a translation before the first @key")
        if any(existing == lang for existing, _ in entries[entry]):
            fail(lc, f"language '{lang}' is given twice for key '{entry}'")
        translation = html_escape_translation(line[4:], lc)

        translation = line[4:]
        if languages.get(lang):
            languages[lang] += 1
        else:
            languages[lang] = 1

        entries[entry].append((lang, translation))
    elif line != "":
        fail(lc, f"bad line '{line}'")

if not entries:
    print(f"ERROR: no translations found in {in_file}")
    sys.exit(-1)

for key, values in entries.items():
    if not values:
        print(f"ERROR: key '{key}' has no translations")
        sys.exit(1)

# server.c falls back to lang_en, and prints translation_lang as the language
# code in /status
if "en" not in languages:
    print("ERROR: there must be an 'en' translation")
    sys.exit(1)

if "lang" not in entries:
    print("ERROR: the '@lang' key is required")
    sys.exit(1)

for lang, value in entries["lang"]:
    if value != lang:
        print(f"ERROR: '@lang' for '{lang}' must be '{lang}', got '{value}'")
        sys.exit(1)

if {lang for lang, _ in entries["lang"]} != set(languages):
    print("ERROR: '@lang' must be given for every language")
    sys.exit(1)

with out_h.open("w", encoding="utf-8") as out:
    wl(out, "#pragma once")
    wl(out)
    wl(out, '#include "types.h"')
    wl(out)
    wl(out, "typedef enum {")
    for lang in languages:
        wl(out, f"\tlang_{lang},")
    wl(out, "\tlang_COUNT")
    wl(out, "} Lang;")
    wl(out)
    wl(out, "typedef enum {")
    for key in entries:
        wl(out, f"\ttranslation_{key},")
    wl(out, "\ttranslation_COUNT")
    wl(out, "} TranslationKey;")
    wl(out)
    wl(out, "typedef struct {")
    wl(out, "\tblk_t key;")
    wl(out, "\tblk_t value;")
    wl(out, "} TranslationEntry;")
    wl(out)
    wl(
        out,
        "extern const TranslationEntry translations[lang_COUNT][translation_COUNT];",
    )
    wl(out)
    wl(out, "Lang lang_from_str(const char *str);")

with out_c.open("w", encoding="utf-8") as out:
    wl(out, '#include "translations.h"')
    wl(out)
    wl(out, "Lang lang_from_str(const char *str)")
    wl(out, "{")
    wl(out, "\tif (!str) {")
    wl(out, "\t\treturn lang_en;")
    wl(out, "\t}")
    for lang in languages:
        wl(out, f"\tif (str[0] == '{lang[0]}' && str[1] == '{lang[1]}') {{")
        wl(out, f"\t\treturn lang_{lang};")
        wl(out, "\t}")
    wl(out, "\treturn lang_en;")
    wl(out, "}")
    wl(out)
    wl(out, "const TranslationEntry translations[lang_COUNT][translation_COUNT] = {")
    for lang in languages:
        wl(out, "\t{")
        for key, values in entries.items():
            found = next((t for t in values if t[0] == lang), None)
            translation = found[1] if found is not None else values[0][1]
            wl(out, "\t\t{")
            wl(out, "\t\t\t.key = " + blk_literal("@" + key + "@") + ",")
            wl(out, "\t\t\t.value = " + blk_literal(translation) + ",")
            wl(out, "\t\t},")
        wl(out, "\t},")
    wl(out, "};")

print(f"wrote {out_h}")
print(f"wrote {out_c}")
