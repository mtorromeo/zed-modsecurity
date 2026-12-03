; Generic patterns come first: in Zed later patterns take precedence.

(boundary) @keyword

; Part A

(timestamp) @string.special

(transaction_id) @constant

[
  (address)
  (port)
] @number

; Parts B and F

(method) @keyword

(target) @link_uri

(protocol) @type

(status_code) @number

(reason) @string

(header_name) @property

(header_value) @string

; Part H

(field_name) @property

((field_name) @keyword
  (#match? @keyword "^(Message|ModSecurity|Apache-Error)$"))

(level) @keyword

(quoted) @string

(backtick_quoted) @string

(tag_name) @attribute

(tag_value) @string

((tag
  name: (tag_name) @_name
  value: (tag_value) @number)
  (#match? @_name "^\\[(id|line|severity|maturity|accuracy) \"$")
  (#match? @number "^[0-9]+$"))

((tag
  name: (tag_name) @_name
  value: (tag_value) @link_uri)
  (#match? @_name "^\\[(file|uri) \"$"))

((tag
  name: (tag_name) @_name
  value: (tag_value) @title)
  (#match? @_name "^\\[msg \"$"))
