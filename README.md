# ModSecurity for Zed

Support for the [ModSecurity](https://modsecurity.org/docs/) rules and
configuration language (SecLang), as used by ModSecurity v2, libModSecurity v3
and the [OWASP CRS](https://coreruleset.org/), in the [Zed](https://zed.dev)
editor:

- syntax highlighting of directives, variables and selectors (`ARGS:id`,
  `!REQUEST_COOKIES:/^_ga/`, `&TX:score`, `XML:/*`), operators (explicit and
  implicit `@rx`, negated), actions (disruptive and flow actions, `id`,
  `phase`, `t:` transformations, `setvar`, `ctl`, …) and `%{macro}` expansions
- regular expression highlighting inside `@rx`/`@rxGlobal` operators
- Apache containers (`<IfModule>`, `<LocationMatch>`, …) wrapped around rules
- outline of containers, rules and actions (by `id`) and markers
- bracket matching, auto-indentation, comment toggling and text objects

Line continuations (`\` at the end of a line) and case-insensitive directive
names are supported. The tree-sitter grammar lives in [`grammar/`](grammar/)
and is tested against the OWASP CRS rules and `modsecurity.conf-recommended`.

## File associations

ModSecurity configuration files usually have the generic `.conf` extension,
which is shared with many other formats, so the extension only claims
`modsecurity.conf`, `modsecurity.conf-recommended`, `crs-setup.conf`,
`crs-setup.conf.example` and files ending in `.modsec` or `.modsecurity`.

Associate other files through
[`file_types`](https://zed.dev/docs/configuring-languages#file-associations)
in your Zed settings, for example:

```json
{
  "file_types": {
    "ModSecurity": [
      "**/modsecurity.d/**/*.conf",
      "**/coreruleset/**/*.conf",
      "**/rules/REQUEST-*.conf",
      "**/rules/RESPONSE-*.conf"
    ]
  }
}
```

## Audit logs

A second language, **ModSecurity Audit Log**, highlights audit logs in the
native format (`SecAuditLogFormat Native`) written by ModSecurity v2 and v3:

- part boundaries (`--c7036611-A--`, `---Lm20Vggw---A--`), the part A header
  (timestamp, transaction id, addresses and ports), request and response lines
  and headers (parts B and F)
- the part H trailer: `Message:`/`ModSecurity:` lines with their outcome
  (`Warning.`, `Access denied with code 403 (phase 2).`), quoted values and
  metadata tags such as `[id "942100"]` and `[msg "…"]`
- the matched rules of part K, highlighted as ModSecurity rules
- request and response bodies, highlighted as JSON or HTML when they look like
  one of them
- outline of entries and their parts

It claims files named `modsec_audit.log` and `modsecurity_audit.log`, and any
file whose first line is a part A boundary, such as the per-transaction files
of the concurrent log storage. The JSON format (`SecAuditLogFormat JSON`) is
plain JSON. Line prefixes added by `SecAuditLogPrefix` and the index file of
concurrent logging are not supported.

## Development

```sh
cd grammar # or grammar-audit-log
tree-sitter generate
tree-sitter test
tree-sitter parse ../examples/modsecurity.conf # or ../examples/modsec_audit.log
```

Install the extension in Zed with `zed: install dev extension` and select this
directory. Zed fetches the grammar from the `repository` and `rev` declared in
`extension.toml`: after changing the grammar, commit it and update `rev`.
