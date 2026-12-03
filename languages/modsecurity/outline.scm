(section
  (start_tag
    "<" @context
    name: (tag_name) @name
    argument: (_)* @context
    ">" @context)) @item

(rule
  "SecRule" @context
  actions: (actions
    (action
      name: (action_name) @_name
      value: (_) @name)
    (#match? @_name "^(?i)id$"))) @item

(action_directive
  ["SecAction" "SecDefaultAction"] @context
  actions: (actions
    (action
      name: (action_name) @_name
      value: (_) @name)
    (#match? @_name "^(?i)id$"))) @item

(action_directive
  "SecDefaultAction" @name) @item

(marker
  "SecMarker" @context
  name: (_) @name) @item
