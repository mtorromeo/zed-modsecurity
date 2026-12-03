; Regular expressions: @rx/@rxGlobal arguments, implicit @rx operators and the
; regular expressions of directives such as SecAuditLogRelevantStatus.

((operator
  name: (operator_name) @_operator
  argument: (operator_argument) @injection.content)
  (#match? @_operator "^(?i)rx(Global)?$")
  (#set! injection.language "regex"))

((operator
  !name
  argument: (operator_argument) @injection.content)
  (#set! injection.language "regex"))

((directive
  name: (directive_name) @_directive
  argument: (string (string_content) @injection.content))
  (#match? @_directive "^(?i)(SecAuditLogRelevantStatus|SecHashMethodRx)$")
  (#set! injection.language "regex"))
