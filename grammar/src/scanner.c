#include "tree_sitter/parser.h"

#include <stdbool.h>
#include <stddef.h>

enum TokenType {
  EOL,
  SEC_RULE,
  SEC_ACTION,
  SEC_DEFAULT_ACTION,
  SEC_RULE_SCRIPT,
  SEC_RULE_UPDATE_ACTION,
  SEC_RULE_UPDATE_TARGET,
  SEC_MARKER,
  INCLUDE,
  DIRECTIVE_NAME,
  ERROR_SENTINEL,
};

/* Directives with a dedicated syntax. Names are matched case-insensitively. */
static const struct {
  const char *name;
  enum TokenType token;
} KEYWORDS[] = {
    {"secrule", SEC_RULE},
    {"secaction", SEC_ACTION},
    {"secdefaultaction", SEC_DEFAULT_ACTION},
    {"secrulescript", SEC_RULE_SCRIPT},
    {"secruleupdateactionbyid", SEC_RULE_UPDATE_ACTION},
    {"secruleupdatetargetbyid", SEC_RULE_UPDATE_TARGET},
    {"secruleupdatetargetbytag", SEC_RULE_UPDATE_TARGET},
    {"secruleupdatetargetbymsg", SEC_RULE_UPDATE_TARGET},
    {"secmarker", SEC_MARKER},
    {"include", INCLUDE},
    {"includeoptional", INCLUDE},
};

#define MAX_NAME 64

void *tree_sitter_modsecurity_external_scanner_create(void) { return NULL; }

void tree_sitter_modsecurity_external_scanner_destroy(void *payload) {}

unsigned tree_sitter_modsecurity_external_scanner_serialize(void *payload, char *buffer) { return 0; }

void tree_sitter_modsecurity_external_scanner_deserialize(void *payload, const char *buffer, unsigned length) {}

static bool is_space(int32_t c) { return c == ' ' || c == '\t' || c == '\f' || c == '\v'; }

static bool is_newline(int32_t c) { return c == '\n' || c == '\r'; }

static bool is_alpha(int32_t c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }

static bool is_word_char(int32_t c) { return is_alpha(c) || (c >= '0' && c <= '9') || c == '_'; }

static int32_t to_lower(int32_t c) { return (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c; }

static bool str_eq(const char *a, const char *b) {
  while (*a && *a == *b) {
    a++;
    b++;
  }
  return *a == *b;
}

/*
 * End of a directive: a line break, or the end of the file. Blank lines are
 * parsed by the grammar. A backslash before the line break is a line continuation and is
 * handled by the grammar's extras instead.
 */
static bool scan_eol(TSLexer *lexer) {
  while (is_space(lexer->lookahead)) {
    lexer->advance(lexer, true);
  }

  if (lexer->eof(lexer)) {
    lexer->mark_end(lexer);
    lexer->result_symbol = EOL;
    return true;
  }

  if (!is_newline(lexer->lookahead)) {
    return false;
  }

  if (lexer->lookahead == '\r') {
    lexer->advance(lexer, false);
  }
  if (lexer->lookahead == '\n') {
    lexer->advance(lexer, false);
  }
  lexer->mark_end(lexer);
  lexer->result_symbol = EOL;
  return true;
}

/* A directive name at the start of a statement. */
static bool scan_directive(TSLexer *lexer, const bool *valid_symbols) {
  while (is_space(lexer->lookahead)) {
    lexer->advance(lexer, true);
  }

  if (!is_alpha(lexer->lookahead)) {
    return false;
  }

  char name[MAX_NAME + 1];
  size_t length = 0;
  while (is_word_char(lexer->lookahead)) {
    if (length < MAX_NAME) {
      name[length] = (char)to_lower(lexer->lookahead);
    }
    length++;
    lexer->advance(lexer, false);
  }
  name[length < MAX_NAME ? length : MAX_NAME] = '\0';
  lexer->mark_end(lexer);

  if (length <= MAX_NAME) {
    for (size_t i = 0; i < sizeof(KEYWORDS) / sizeof(KEYWORDS[0]); i++) {
      if (str_eq(name, KEYWORDS[i].name) && valid_symbols[KEYWORDS[i].token]) {
        lexer->result_symbol = KEYWORDS[i].token;
        return true;
      }
    }
  }

  lexer->result_symbol = DIRECTIVE_NAME;
  return true;
}

bool tree_sitter_modsecurity_external_scanner_scan(void *payload, TSLexer *lexer, const bool *valid_symbols) {
  if (valid_symbols[ERROR_SENTINEL]) {
    return false;
  }

  if (valid_symbols[EOL] && scan_eol(lexer)) {
    return true;
  }

  if (valid_symbols[DIRECTIVE_NAME]) {
    return scan_directive(lexer, valid_symbols);
  }

  return false;
}
