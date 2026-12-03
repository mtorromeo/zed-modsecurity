; Generic patterns come first: in Zed later patterns take precedence.

(comment) @comment

; Directives

(directive_name) @keyword

[
  "SecRule"
  "SecAction"
  "SecDefaultAction"
  "SecRuleScript"
  "SecRuleUpdateActionById"
  "SecRuleUpdateTarget"
  "SecMarker"
  "Include"
] @keyword

(string) @string

(word) @string.special

((word) @number
  (#match? @number "^[0-9]+(-[0-9]+)?$"))

((word) @constant
  (#match? @constant "^(?i)(On|Off|DetectionOnly|RelevantOnly|Serial|Concurrent|HTTPS|Native|JSON|Reject|ProcessPartial|Abort|Warn|KeyOnly|SessionID|RemoteIP)$"))

(marker
  name: (_) @label)

(include
  path: (_) @link_uri)

(rule_script
  script: (_) @link_uri)

; Sections

[
  "<"
  "</"
  ">"
] @punctuation.bracket

(tag_name) @tag

(start_tag
  argument: (word) @attribute)

; Variables

(variables "\"" @string)

(variable_name) @variable.special

(selector) @property

(regex_selector) @string.regex

[
  (exclusion)
  (count)
] @operator

"|" @operator

":" @punctuation.delimiter

; Operators

(operator "\"" @string)

(negation) @operator

(operator "@" @function)

(operator_name) @function

(operator_argument) @string

; Actions

(actions "\"" @string)

"," @punctuation.delimiter

(action_name) @attribute

(action_value) @string

(quoted_value) @string

((action
  name: (action_name) @_name
  value: (action_value) @number)
  (#match? @number "^[+-]?[0-9]+$"))

((action
  name: (action_name) @keyword)
  (#match? @keyword "^(?i)(allow|block|deny|drop|pass|pause|proxy|redirect)$"))

((action
  name: (action_name) @keyword)
  (#match? @keyword "^(?i)(chain|skip|skipAfter)$"))

((action
  name: (action_name) @_name
  value: (_) @number)
  (#match? @_name "^(?i)(id|phase|status|rev|accuracy|maturity)$"))

((action
  name: (action_name) @_name
  value: (_) @constant)
  (#match? @_name "^(?i)phase$")
  (#match? @constant "^(?i)(request|response|logging)$"))

((action
  name: (action_name) @_name
  value: (_) @constant)
  (#match? @_name "^(?i)severity$"))

((action
  name: (action_name) @_name
  value: (_) @function)
  (#eq? @_name "t"))

((action
  name: (action_name) @_name
  value: (_) @label)
  (#match? @_name "^(?i)(skipAfter|marker)$"))

((action
  name: (action_name) @_name
  value: (action_value) @variable)
  (#match? @_name "^(?i)(setvar|setenv|setsid|setuid|setrsc|initcol|expirevar|deprecatevar|ctl)$"))

((action
  name: (action_name) @_name
  value: (action_value) @link_uri)
  (#match? @_name "^(?i)(redirect|proxy|exec)$"))

; Macros

(macro_expansion) @string.special
