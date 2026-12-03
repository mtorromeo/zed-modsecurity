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

## Development

```sh
cd grammar
tree-sitter generate
tree-sitter test
tree-sitter parse ../examples/modsecurity.conf
```

Install the extension in Zed with `zed: install dev extension` and select this
directory. Zed fetches the grammar from the `repository` and `rev` declared in
`extension.toml`: after changing the grammar, commit it and update `rev`.
