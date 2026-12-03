/**
 * @file ModSecurity (SecLang) configuration language grammar for tree-sitter
 * @license MIT
 *
 * Covers the configuration language of ModSecurity v2 and libModSecurity v3
 * as documented in the reference manual (https://modsecurity.org/docs/).
 *
 * The language is line oriented: a directive ends at the end of the line,
 * unless the line ends with a backslash (line continuation). Line endings are
 * emitted by the external scanner (src/scanner.c), which also lexes directive
 * names case-insensitively.
 */

/// <reference types="tree-sitter-cli/dsl" />
// @ts-check

/**
 * @param {RuleOrLiteral} rule
 * @param {RuleOrLiteral} separator
 */
function sepBy1(rule, separator) {
  return seq(rule, repeat(seq(separator, rule)));
}

// A macro expansion: %{VAR}, %{COLLECTION.KEY} or %{COLLECTION:KEY}.
const MACRO = /%\{[^}\s"']*\}/;

module.exports = grammar({
  name: 'modsecurity',

  // A backslash at the end of a line joins it with the next one.
  extras: _ => [/[ \t]+/, /\\\r?\n/],

  externals: $ => [
    $._eol,
    $._sec_rule,
    $._sec_action,
    $._sec_default_action,
    $._sec_rule_script,
    $._sec_rule_update_action,
    $._sec_rule_update_target,
    $._sec_marker,
    $._include,
    $.directive_name,
    $._error_sentinel,
  ],

  supertypes: $ => [$._statement],

  rules: {
    source_file: $ => repeat($._line),

    _line: $ => choice($._statement, $._blank_line),

    _blank_line: _ => /\r?\n/,

    _statement: $ => choice(
      $.comment_line,
      $.rule,
      $.action_directive,
      $.rule_script,
      $.update_action_directive,
      $.update_target_directive,
      $.marker,
      $.include,
      $.directive,
      $.section,
    ),

    comment_line: $ => seq($.comment, $._eol),

    comment: _ => token(/#[^\r\n]*/),

    // SecRule VARIABLES OPERATOR [ACTIONS]
    rule: $ => seq(
      alias($._sec_rule, 'SecRule'),
      field('variables', $.variables),
      field('operator', $.operator),
      optional(field('actions', $.actions)),
      $._eol,
    ),

    // SecAction ACTIONS / SecDefaultAction ACTIONS
    action_directive: $ => seq(
      choice(
        alias($._sec_action, 'SecAction'),
        alias($._sec_default_action, 'SecDefaultAction'),
      ),
      optional(field('actions', $.actions)),
      $._eol,
    ),

    // SecRuleScript /path/to/script.lua [ACTIONS]
    rule_script: $ => seq(
      alias($._sec_rule_script, 'SecRuleScript'),
      field('script', $._argument),
      optional(field('actions', $.actions)),
      $._eol,
    ),

    // SecRuleUpdateActionById ID ACTIONS
    update_action_directive: $ => seq(
      alias($._sec_rule_update_action, 'SecRuleUpdateActionById'),
      field('target', $._argument),
      field('actions', $.actions),
      $._eol,
    ),

    // SecRuleUpdateTargetById|ByTag|ByMsg TARGET VARIABLES [REPLACEMENT]
    update_target_directive: $ => seq(
      alias($._sec_rule_update_target, 'SecRuleUpdateTarget'),
      field('target', $._argument),
      field('variables', $.variables),
      optional(field('replacement', $.variables)),
      $._eol,
    ),

    // SecMarker LABEL
    marker: $ => seq(
      alias($._sec_marker, 'SecMarker'),
      field('name', $._argument),
      $._eol,
    ),

    // Include / IncludeOptional PATH
    include: $ => seq(
      alias($._include, 'Include'),
      field('path', $._argument),
      $._eol,
    ),

    // Any other directive, e.g. `SecRuleEngine On`.
    directive: $ => seq(
      field('name', $.directive_name),
      repeat(field('argument', $._argument)),
      $._eol,
    ),

    // Apache-style container: <IfModule mod_security2.c> ... </IfModule>
    section: $ => seq(
      $.start_tag,
      $._eol,
      repeat($._line),
      $.end_tag,
      $._eol,
    ),

    start_tag: $ => seq(
      '<',
      field('name', $.tag_name),
      repeat(field('argument', choice($.string, alias(/[^\s<>"]+/, $.word)))),
      '>',
    ),

    end_tag: $ => seq('</', field('name', $.tag_name), '>'),

    tag_name: _ => token.immediate(/[A-Za-z][A-Za-z0-9_]*/),

    _argument: $ => choice($.string, $.word),

    string: $ => seq(
      '"',
      optional(alias(token.immediate(/([^"\\\r\n]|\\(.|\r?\n))+/), $.string_content)),
      token.immediate('"'),
    ),

    word: _ => /([^\s"\\]|\\[^\r\n])+/,

    // Variables

    variables: $ => choice(
      $._variable_list,
      seq('"', $._variable_list, token.immediate('"')),
    ),

    _variable_list: $ => sepBy1($.variable, token.immediate('|')),

    variable: $ => seq(
      optional(alias(token(prec(1, '!')), $.exclusion)),
      optional(alias(token(prec(1, '&')), $.count)),
      field('name', $.variable_name),
      optional(seq(
        token.immediate(':'),
        field('selector', choice($.regex_selector, $.selector)),
      )),
    ),

    variable_name: _ => /[A-Za-z_][A-Za-z0-9_]*/,

    // A key (`ARGS:id`) or an XPath expression (`XML:/*`).
    selector: _ => token.immediate(/([^|\s"\\]|\\[^\r\n])+/),

    // A regular expression between slashes (`ARGS:/^id_/`).
    regex_selector: _ => token.immediate(prec(1, /\/([^\/|\s"\\]|\\[^\r\n])+\//)),

    // Operator

    operator: $ => choice(
      seq(
        '"',
        optional(choice(
          seq(optional($.negation), $._explicit_operator),
          seq(optional($.negation), field('argument', $.operator_argument)),
          $.negation,
        )),
        token.immediate('"'),
      ),
      seq(
        optional($.negation),
        choice(
          $._explicit_operator,
          field('argument', alias($._bare_operator_argument, $.operator_argument)),
        ),
      ),
    ),

    negation: _ => token(prec(2, '!')),

    _explicit_operator: $ => seq(
      token(prec(2, '@')),
      field('name', $.operator_name),
      optional(field('argument', $.operator_argument)),
    ),

    operator_name: _ => token.immediate(/[A-Za-z][A-Za-z0-9_]*/),

    operator_argument: $ => repeat1(choice(
      /([^"\\%\s]|\\(.|\r?\n)|%[^{"\s])([^"\\%\r\n]|\\(.|\r?\n)|%[^{"\r\n])*/,
      $.macro_expansion,
    )),

    _bare_operator_argument: _ => /[^\s"!@\\:|]([^\s"\\]|\\[^\r\n])*/,

    // Actions

    actions: $ => choice(
      seq(
        '"',
        optional(seq(sepBy1($.action, ','), optional(','))),
        token.immediate('"'),
      ),
      sepBy1(alias($._bare_action, $.action), token.immediate(',')),
    ),

    action: $ => seq(
      field('name', $.action_name),
      optional(seq(
        ':',
        field('value', choice($.quoted_value, $.action_value)),
      )),
    ),

    _bare_action: $ => seq(
      field('name', $.action_name),
      optional(seq(
        token.immediate(':'),
        field('value', choice(
          $.quoted_value,
          alias($._bare_action_value, $.action_value),
        )),
      )),
    ),

    action_name: _ => /[A-Za-z][A-Za-z0-9_]*/,

    quoted_value: $ => seq(
      '\'',
      repeat(choice(
        token.immediate(/([^'"\\%]|\\(.|\r?\n)|%[^{'"])+/),
        alias(token.immediate(MACRO), $.macro_expansion),
      )),
      token.immediate('\''),
    ),

    action_value: $ => repeat1(choice(
      /([^,"'\\%\s]|\\[^\r\n]|%[^{,"\s])([^,"'\\%\r\n]|\\[^\r\n]|%[^{,"\r\n])*/,
      $.macro_expansion,
    )),

    _bare_action_value: $ => repeat1(choice(
      token.immediate(/([^,"'\\%\s]|\\[^\r\n]|%[^{,"\s])+/),
      alias(token.immediate(MACRO), $.macro_expansion),
    )),

    macro_expansion: _ => token(prec(3, MACRO)),
  },
});
