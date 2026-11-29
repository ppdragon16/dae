/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package config_parser

import (
	"errors"
	"fmt"

	"github.com/antlr4-go/antlr/v4"
	"github.com/daeuniverse/dae/config_dist"
)

// ErrUnsupportedListSyntax is returned for values written as a JSON-style list
// (`a: ['x']`). The grammar cannot parse those -- the adaptive predictor recurses
// until the goroutine stack overflows, which kills the process instead of reporting
// a config error -- while a plain comma-separated value (`a: 'x,y'`) is what every
// []string field expects.
var ErrUnsupportedListSyntax = errors.New("list value in brackets is not supported; write the values comma-separated in one quoted string, e.g. a: 'x,y'")

// checkListSyntax scans the tokens for a value that starts with '[' (a JSON-style
// list) so the process reports an error instead of recursing until the goroutine
// stack overflows. An annotation bracket follows an expression, never a ':'.
//
// Token text is compared rather than token types: the generated constants are
// unexported and their numbering is an artifact of the grammar.
func checkListSyntax(lexer antlr.Lexer) error {
	prev := ""
	for {
		t := lexer.NextToken()
		if t.GetTokenType() == antlr.TokenEOF {
			return nil
		}
		switch t.GetText() {
		case " ", "\t", "\n", "\r":
			continue
		}
		if t.GetChannel() != antlr.TokenDefaultChannel {
			continue
		}
		text := t.GetText()
		if prev == ":" && text == "[" {
			return ErrUnsupportedListSyntax
		}
		prev = text
	}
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
	errorListener := NewConsoleErrorListener()
	if err := checkListSyntax(dae_config.Newdae_configLexer(antlr.NewInputStream(in))); err != nil {
		return nil, err
	}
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
