/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package config_parser

import (
	"errors"
	"fmt"
	"unicode"

	"github.com/antlr4-go/antlr/v4"
	"github.com/daeuniverse/dae/config_dist"
)

// ErrUnsupportedListSyntax is returned for values written as a JSON-style list
// (`a: ['x']`). The grammar cannot parse those -- the adaptive predictor recurses
// until the goroutine stack overflows, which kills the process instead of reporting
// a config error -- while a plain comma-separated value (`a: 'x,y'`) is what every
// []string field expects.
var ErrUnsupportedListSyntax = errors.New("list value in brackets is not supported; write the values comma-separated in one quoted string, e.g. a: 'x,y'")

// isIdentifierText reports whether s could be an ID token (a function name).
// The grammar has no exported token constant for ID, and comparing token
// numbers is fragile because they are generated artifacts.
func isIdentifierText(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if i == 0 {
			if r != '_' && !unicode.IsLetter(r) {
				return false
			}
			continue
		}
		if r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

// checkSyntax scans the token stream once before the parser is built. The
// generated grammar has a few constructs that do not fail cleanly: a JSON-style
// list after ':' and grouping parentheses send the adaptive predictor into
// unbounded recursion (a fatal goroutine stack overflow, which the recover in
// Parse cannot catch), and '|' is not a token at all. This also surfaces plain
// lexer errors before the parser runs, so a typo fails the config load instead
// of crashing the daemon.
//
// Token text is compared rather than token types: the generated constants are
// unexported and their numbering is an artifact of the grammar.
func checkSyntax(lexer antlr.Lexer, errorListener *ConsoleErrorListener) error {
	prev := ""
	for {
		t := lexer.NextToken()
		if t.GetTokenType() == antlr.TokenEOF {
			break
		}
		if t.GetChannel() != antlr.TokenDefaultChannel {
			continue
		}
		text := t.GetText()
		if prev == ":" && text == "[" {
			return ErrUnsupportedListSyntax
		}
		if text == "(" && !isIdentifierText(prev) {
			return fmt.Errorf("invalid config: '(' may only follow a function name; parentheses cannot group expressions, write e.g. subtag(a, b) or one filter line per alternative")
		}
		prev = text
	}
	if errorListener.ErrorBuilder.Len() != 0 {
		return fmt.Errorf("invalid config syntax: %v (hint: '|' is not supported; write subtag(a, b) for alternatives or one filter line per alternative)", errorListener.ErrorBuilder.String())
	}
	return nil
}

func Parse(in string) (sections []*Section, err error) {
	defer func() {
		if r := recover(); r != nil {
			// The walker contains defensive panics and bare type assertions
			// that ANTLR error-recovery trees can trip. A malformed config
			// must surface as a parse error instead of crashing the process.
			sections = nil
			err = fmt.Errorf("failed to parse config: unexpected parser state: %v", r)
		}
	}()
	scanLexer := dae_config.Newdae_configLexer(antlr.NewInputStream(in))
	scanLexer.RemoveErrorListeners()
	syntaxListener := NewConsoleErrorListener()
	scanLexer.AddErrorListener(syntaxListener)
	if err := checkSyntax(scanLexer, syntaxListener); err != nil {
		return nil, err
	}
	errorListener := NewConsoleErrorListener()
	lexer := dae_config.Newdae_configLexer(antlr.NewInputStream(in))
	lexer.RemoveErrorListeners()
	lexer.AddErrorListener(errorListener)
	input := antlr.NewCommonTokenStream(lexer, 0)

	parser := dae_config.Newdae_configParser(input)
	parser.RemoveErrorListeners()
	parser.AddErrorListener(errorListener)
	parser.BuildParseTrees = true
	tree := parser.Start()

	walker := NewWalker(parser)
	antlr.ParseTreeWalkerDefault.Walk(walker, tree)
	if errorListener.ErrorBuilder.Len() != 0 {
		return nil, fmt.Errorf("%v", errorListener.ErrorBuilder.String())
	}

	return walker.Sections, nil
}
