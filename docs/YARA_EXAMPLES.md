# YARA Rule Examples

ShellHunt-Pro implements a safe subset of YARA over decoded text, not native binary-file YARA. The examples use only supported constructs.

These four rules are standalone examples you can save in a `.yar` file and import into ShellHunt-Pro as custom rules. They use benign strings and byte sequences for learning. A YARA match is an indicator that the rule's condition is true; it does not by itself prove that a file is malicious.

## 1. Plain text string

```yara
rule Example_Config_Marker
{
    meta:
        description = "Finds a sample configuration marker"
        example = "text string"
    strings:
        $marker = "SHELLHUNT_SAMPLE_CONFIG" ascii
    condition:
        $marker
}
```

Line by line:

- `rule Example_Config_Marker` gives the rule a unique name.
- `{` begins the rule body.
- `meta:` starts optional descriptive fields.
- `description` explains what this teaching rule looks for.
- `example` labels the string technique being demonstrated.
- `strings:` starts the string declarations.
- `$marker` names the string; `ascii` asks YARA to match its ASCII bytes.
- `condition:` starts the Boolean expression that decides whether the rule matches.
- `$marker` makes the rule match when that string is present.
- `}` ends the rule.

Expected result: a file containing `SHELLHUNT_SAMPLE_CONFIG` matches. A file without that exact text does not.

## 2. Regular expression

```yara
rule Example_Ticket_Id
{
    meta:
        description = "Finds a sample ticket identifier"
        example = "regular expression"
    strings:
        $ticket = /TICKET-[0-9]{4}/ ascii
    condition:
        $ticket
}
```

Line by line:

- `rule Example_Ticket_Id` names this rule.
- `{` begins its body.
- `meta:` introduces descriptive fields.
- `description` says what the example identifies.
- `example` records the technique.
- `strings:` introduces the string to search for.
- `$ticket` names the regex. `/.../` delimits it; `[0-9]{4}` means four digits after `TICKET-`.
- `condition:` begins the match expression.
- `$ticket` requires at least one regex match.
- `}` ends the rule.

Expected result: `TICKET-4821` matches. `TICKET-82` and text with no `TICKET-` prefix do not.

## 3. Hexadecimal bytes in text

```yara
rule Example_ASCII_Bytes
{
    meta:
        description = "Finds the harmless ASCII word SAMPLE"
        example = "hex string"
    strings:
        $sample = { 53 41 4D 50 4C 45 }
    condition:
        $sample
}
```

Line by line:

- `rule Example_ASCII_Bytes` names the rule.
- `{` begins its body.
- `meta:` introduces descriptive fields.
- `description` identifies the benign byte pattern used here.
- `example` labels the technique.
- `strings:` introduces strings and byte patterns.
- `$sample` names the hex pattern; each pair inside `{ }` is one byte.
- `condition:` begins the match expression.
- `$sample` requires those bytes to occur anywhere in the scanned text.
- `}` ends the rule.

Expected result: the text `prefix SAMPLE suffix` matches; `prefix OTHER suffix` does not. These ASCII bytes work with ShellHunt-Pro’s text scanner.

## 4. Combined condition

```yara
rule Example_Document_With_Marker
{
    meta:
        description = "Finds a sample document with both markers"
        example = "condition operators"
    strings:
        $title = "SAMPLE REPORT" ascii nocase
        $status = "STATUS: COMPLETE" ascii
    condition:
        all of them and filesize < 1MB
}
```

Line by line:

- `rule Example_Document_With_Marker` names the rule.
- `{` begins its body.
- `meta:` introduces descriptive fields.
- `description` summarizes the example's purpose.
- `example` labels the condition technique.
- `strings:` introduces the two text markers.
- `$title` names a case-insensitive ASCII string.
- `$status` names a second ASCII string.
- `condition:` begins the Boolean expression.
- `all of them` requires both declared strings; `and filesize < 1MB` also requires a file smaller than one megabyte.
- `}` ends the rule.

Expected result: a file under one megabyte containing both markers matches, regardless of the title's letter case. A file missing either marker or at least one megabyte in size does not.

## Importing and trying the rules

1. Copy one complete rule code block, including its `rule` declaration and braces, into a file ending in `.yar`.
2. In ShellHunt-Pro, load that file through the custom YARA rules option or the custom rules control in the GUI.
3. Try the benign matching and nonmatching examples described under that rule. For the hex example, use harmless text files containing `SAMPLE` and `OTHER`; no executable content is needed.

Rule loading and custom rule controls can vary by ShellHunt-Pro version. If a rule is rejected, check that the full block was copied and that the installed YARA support accepts the syntax shown.
