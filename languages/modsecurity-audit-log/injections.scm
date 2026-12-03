; Part K holds the matched rules in SecLang syntax.
((rules) @injection.content
  (#set! injection.language "ModSecurity"))

; Request and response bodies.
((body) @injection.content
  (#match? @injection.content "^\\s*[{\\[]")
  (#set! injection.language "json"))

((body) @injection.content
  (#match? @injection.content "^\\s*<")
  (#set! injection.language "html"))
