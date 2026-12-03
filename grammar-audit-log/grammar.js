/**
 * @file ModSecurity native audit log grammar for tree-sitter
 * @license MIT
 *
 * Covers the native (non-JSON) audit log format written by ModSecurity v2 and
 * libModSecurity v3 (https://modsecurity.org/docs/4-logging/). An entry is
 * split into parts by boundary lines (`--c7036611-A--` in v2,
 * `---Lm20Vggw---A--` in v3); part A starts an entry and part Z ends it.
 */

/// <reference types="tree-sitter-cli/dsl" />
// @ts-check

/**
 * A boundary line for the given part letters.
 * @param {string} letters character class content, e.g. 'A' or 'CDE'
 */
function boundary(letters) {
  return token(prec(1, new RegExp(`-{2,3}[0-9A-Za-z]+-{1,3}[${letters}]--`)));
}

module.exports = grammar({
  name: 'modsecurity_audit_log',

  extras: _ => [/[ \t]+/],

  conflicts: _ => [],

  rules: {
    source_file: $ => seq(
      repeat($._newline),
      repeat($._part),
      repeat($.entry),
    ),

    // An audit log entry: part A followed by the other parts, up to the next
    // part A.
    entry: $ => seq($.header_part, repeat($._part)),

    _part: $ => choice(
      $.request_headers_part,
      $.response_headers_part,
      $.trailer_part,
      $.rules_part,
      $.body_part,
    ),

    _newline: _ => /\r?\n/,

    // Part A: [timestamp] transaction_id client_ip client_port server_ip server_port
    header_part: $ => seq(
      alias(boundary('A'), $.boundary),
      repeat(choice($.audit_header, $._newline)),
    ),

    audit_header: $ => seq(
      $.timestamp,
      optional(seq(
        alias($._field, $.transaction_id),
        optional(seq(
          alias($._field, $.address),
          optional(seq(
            alias($._field, $.port),
            optional(seq(
              alias($._field, $.address),
              optional(alias($._field, $.port)),
            )),
          )),
        )),
      )),
    ),

    timestamp: _ => /\[[^\]\r\n]*\]/,

    _field: _ => /[^\s\[]\S*/,

    // Part B: request line and request headers.
    request_headers_part: $ => seq(
      alias(boundary('B'), $.boundary),
      repeat($._newline),
      optional(seq(
        $.request_line,
        $._newline,
        repeat(choice($.header, $._newline)),
      )),
    ),

    request_line: $ => seq(
      field('method', $.method),
      field('target', $.target),
      optional(field('protocol', $.protocol)),
    ),

    method: _ => /\S+/,

    target: _ => /\S+/,

    // Part F: response status line and response headers.
    response_headers_part: $ => seq(
      alias(boundary('F'), $.boundary),
      repeat($._newline),
      optional(seq(
        $.status_line,
        $._newline,
        repeat(choice($.header, $._newline)),
      )),
    ),

    status_line: $ => seq(
      field('protocol', $.protocol),
      optional(seq(
        field('status', $.status_code),
        optional(field('reason', $.reason)),
      )),
    ),

    protocol: _ => /HTTP\/[0-9.]+/,

    status_code: _ => /[0-9]+/,

    reason: _ => /[^\s][^\r\n]*/,

    header: $ => seq(
      field('name', $.header_name),
      token.immediate(':'),
      optional(field('value', $.header_value)),
    ),

    header_name: _ => /[^:\s]+/,

    header_value: _ => /[^\s][^\r\n]*/,

    // Part H: audit log trailer.
    trailer_part: $ => seq(
      alias(boundary('H'), $.boundary),
      repeat(choice($.trailer_line, $._newline)),
    ),

    trailer_line: $ => seq(
      field('name', $.field_name),
      token.immediate(':'),
      optional($.level),
      repeat(choice(
        $.text,
        $.quoted,
        $.backtick_quoted,
        $.tag,
      )),
    ),

    field_name: _ => /[A-Za-z][A-Za-z0-9_-]*/,

    // "Warning.", "Access denied with code 403 (phase 2).", ...
    level: _ => token(prec(2, /(Warning|Access (denied|allowed)|Pausing|Intercepted)[^.\r\n]*\./)),

    text: _ => choice(
      token(prec(1, /[^\s"`\[][^"`\[\r\n]*/)),
      // Stray quotes and brackets that do not start a string or a tag.
      '"',
      '`',
      '[',
    ),

    // A double-quoted string. It cannot contain ` [`: v3 writes
    // `Matched "Operator ...` without a closing quote, and the string must not
    // swallow the metadata tags that follow it.
    quoted: _ => /"([^"\\\r\n \[]|\\.|\[)*( +([^"\\\r\n \[]|\\.)([^"\\\r\n \[]|\\.|\[)*)* *"/,

    // v3 quotes values as `value'
    backtick_quoted: _ => /`[^'\r\n]*'/,

    // [id "942100"]
    tag: $ => seq(
      field('name', alias(token(prec(1, /\[[A-Za-z_]+ "/)), $.tag_name)),
      optional(field('value', alias(token.immediate(/([^"\\\r\n]|\\.)+/), $.tag_value))),
      token.immediate('"]'),
    ),

    // Part K: matched rules, in SecLang syntax.
    rules_part: $ => seq(
      alias(boundary('K'), $.boundary),
      optional($.rules),
    ),

    rules: $ => repeat1(choice($._line, $._newline)),

    // Any other part (request/response bodies, Z, ...).
    body_part: $ => seq(
      alias(boundary('CDEGIJLMNOPQRSTUVWXYZ'), $.boundary),
      optional($.body),
    ),

    body: $ => repeat1(choice($._line, $._newline)),

    _line: _ => /[^\r\n]+/,
  },
});
