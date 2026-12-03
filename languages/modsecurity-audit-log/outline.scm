(entry
  (header_part
    (audit_header
      (timestamp) @name
      (transaction_id)? @name))) @item

(request_headers_part (boundary) @name) @item
(response_headers_part (boundary) @name) @item
(trailer_part (boundary) @name) @item
(rules_part (boundary) @name) @item
(body_part (boundary) @name) @item
