// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Byte-level config patching for the three editable pieces of the config text.
//
// The panel changes values that live inside the config file, and each of them
// has its own shape:
//
//   - a group's `redirect:` value              (group { fb { redirect: mix } })
//   - the `[priority: ...]` annotation of the  (group { hk { filter: ... } })
//     `filter:` line that owns a dialer's
//     priority
//   - one `dns.static` entry                   (dns { static { nas { ... } } })
//
// All three must be rewritten *in place*: re-emitting a parsed config would
// reformat the whole file (multi-line blocks become one-liners, quotes and
// comments are lost), which is unacceptable for a file the operator also edits
// by hand. Only the bytes that carry the edited value change; everything else,
// including sibling blocks and the block's own braces, stays as it was.
//
// The scanner below understands exactly what those edits need: comments, quoted
// strings, brace/bracket nesting and "one param per line". It never rewrites
// anything it did not have to touch.

// syntaxError marks a config text the patcher cannot edit safely.
type syntaxError struct{ msg string }

func (e *syntaxError) Error() string { return e.msg }

func syntaxErrorf(format string, args ...any) error {
	return &syntaxError{msg: fmt.Sprintf(format, args...)}
}

// isWordChar reports whether c can be part of a bare word (a section or group
// name).
func isWordChar(c byte) bool {
	return c == '_' || c == '-' || c == '.' || c == ':' || c == '/' ||
		(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// isKeyChar is the narrower set for a param key: unlike a value, the key stops
// at the colon.
func isKeyChar(c byte) bool {
	return c == '_' || c == '-' || c == '.' ||
		(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// skipSpaceAndComments advances past whitespace, #-comments, and /* */ blocks.
func skipSpaceAndComments(s string, i int) int {
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			i++
		case '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case '/':
			if i+1 < len(s) && s[i+1] == '*' {
				i += 2
				for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
					i++
				}
				if i+1 < len(s) {
					i += 2
				} else {
					i = len(s)
				}
				continue
			}
			return i
		default:
			return i
		}
	}
	return i
}

// skipQuoted returns the index just past the quoted string starting at i.
func skipQuoted(s string, i int) int {
	q := s[i]
	i++
	for i < len(s) {
		if s[i] == '\\' {
			i += 2
			continue
		}
		if s[i] == q {
			return i + 1
		}
		i++
	}
	return min(i, len(s))
}

// matchBrace returns the index of the closing brace matching the one at i,
// skipping quoted strings and comments.
func matchBrace(s string, i int) (int, error) {
	depth := 0
	for i < len(s) {
		switch s[i] {
		case '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
			continue
		case '/':
			if i+1 < len(s) && s[i+1] == '*' {
				i += 2
				for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
					i++
				}
				if i+1 < len(s) {
					i += 2
				} else {
					i = len(s)
				}
				continue
			}
		case '\'', '"':
			i = skipQuoted(s, i)
			continue
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i, nil
			}
		}
		i++
	}
	return 0, syntaxErrorf("unbalanced braces")
}

// findNamedBlockRange returns the body range [start, end) of the first
// `name { ... }` block at the top level of s starting at byte offset from.
// It returns found=false, err=nil when no matching block exists (avoiding
// error allocations during multi-file scans), and only returns a non-nil err
// on malformed braces.
func findNamedBlockRange(s string, from int, name string) (start, end int, found bool, err error) {
	for pos := from; pos < len(s); {
		pos = skipSpaceAndComments(s, pos)
		if pos >= len(s) {
			break
		}
		if s[pos] == '\'' || s[pos] == '"' {
			pos = skipQuoted(s, pos)
			continue
		}
		if s[pos] == '{' {
			blockEnd, err := matchBrace(s, pos)
			if err != nil {
				return 0, 0, false, err
			}
			pos = blockEnd + 1
			continue
		}
		wordStart := pos
		for pos < len(s) && isWordChar(s[pos]) {
			pos++
		}
		if pos == wordStart {
			pos++
			continue
		}
		word := s[wordStart:pos]
		p := skipSpaceAndComments(s, pos)
		if p < len(s) && s[p] == '{' {
			blockEnd, err := matchBrace(s, p)
			if err != nil {
				return 0, 0, false, err
			}
			if word == name {
				return p + 1, blockEnd, true, nil
			}
			pos = blockEnd + 1
			continue
		}
		pos = p
	}
	return 0, 0, false, nil
}

// findNamedBlock returns the body range [start, end) of the first `name { ... }`
// block at the top level of s. Nested blocks and substring identifier matches
// (such as `my_group {` when searching for `group`) are skipped cleanly.
func findNamedBlock(s, name, notFoundFmt string) (start, end int, err error) {
	start, end, found, err := findNamedBlockRange(s, 0, name)
	if err != nil {
		return 0, 0, err
	}
	if !found {
		return 0, 0, syntaxErrorf(notFoundFmt, name)
	}
	return start, end, nil
}

// findSectionChild scans top-level `section { ... }` blocks in s without
// allocating. It records the first matching section body range and, when child
// is non-empty, returns the absolute byte range of the first `child { ... }`
// block found inside any top-level `section` block.
func findSectionChild(s, section, child string) (secStart, secEnd, childStart, childEnd int, hasSection, hasChild bool, err error) {
	for pos := 0; pos < len(s); {
		sStart, sEnd, found, ferr := findNamedBlockRange(s, pos, section)
		if ferr != nil {
			return 0, 0, 0, 0, false, false, ferr
		}
		if !found {
			break
		}
		if !hasSection {
			secStart, secEnd = sStart, sEnd
			hasSection = true
		}
		if child == "" {
			return secStart, secEnd, 0, 0, true, false, nil
		}
		cStart, cEnd, cFound, cerr := findNamedBlockRange(s[sStart:sEnd], 0, child)
		if cerr != nil {
			return 0, 0, 0, 0, false, false, cerr
		}
		if cFound {
			return sStart, sEnd, sStart + cStart, sStart + cEnd, true, true, nil
		}
		pos = sEnd + 1
	}
	return secStart, secEnd, 0, 0, hasSection, false, nil
}

// findTopBlock returns the body range [start, end) of the first top-level
// `name { ... }` block.
func findTopBlock(s, name string) (start, end int, err error) {
	return findNamedBlock(s, name, "%q section not found")
}

// findChildBlock returns the body range of a `name { ... }` block inside a
// section body.
func findChildBlock(body, name string) (start, end int, err error) {
	return findNamedBlock(body, name, "block %q not found")
}

// groupBody locates the body of the block named name inside a `group { ... }`
// section. It returns the byte range [start, end) of the body content.
func groupBody(s, name string) (start, end int, err error) {
	_, _, cStart, cEnd, _, hasChild, err := findSectionChild(s, "group", name)
	if err != nil {
		return 0, 0, err
	}
	if !hasChild {
		return 0, 0, syntaxErrorf("group %q not found", name)
	}
	return cStart, cEnd, nil
}

// param is one `key: value` entry of a block body.
type param struct {
	key              string
	valStart, valEnd int // value range, trimmed of surrounding spaces
	lineStart        int // offset of the line's indentation
	lineEnd          int // offset just past the trailing newline (or len(body))
}

// bodyParams splits a block body into params, one per line. Values that continue
// over several lines (a multi-line annotation) stay in the same param.
func bodyParams(body string) []param {
	var out []param
	i := 0
	for i < len(body) {
		// Start of a line.
		lineStart := i
		j := i
		for j < len(body) && (body[j] == ' ' || body[j] == '\t') {
			j++
		}
		if j >= len(body) || body[j] == '\n' || body[j] == '#' || body[j] == '}' {
			for j < len(body) && body[j] != '\n' {
				j++
			}
			i = j + 1
			continue
		}
		// key :
		keyStart := j
		for j < len(body) && isKeyChar(body[j]) {
			j++
		}
		key := body[keyStart:j]
		k := j
		for k < len(body) && (body[k] == ' ' || body[k] == '\t') {
			k++
		}
		if key == "" || k >= len(body) || body[k] != ':' {
			// Not a param line; skip it.
			for j < len(body) && body[j] != '\n' {
				j++
			}
			i = j + 1
			continue
		}
		valStart := k + 1
		for valStart < len(body) && (body[valStart] == ' ' || body[valStart] == '\t') {
			valStart++
		}
		// Value runs until the newline that is not inside quotes/brackets and
		// not part of a continuation.
		p := valStart
		depth := 0
		for p < len(body) {
			c := body[p]
			switch c {
			case '#':
				if depth == 0 {
					goto valueDone
				}
				for p < len(body) && body[p] != '\n' {
					p++
				}
				continue
			case '\'', '"':
				p = skipQuoted(body, p)
				continue
			case '[':
				depth++
			case ']':
				if depth > 0 {
					depth--
				}
			case '\n':
				if depth == 0 {
					goto valueDone
				}
			}
			p++
		}
	valueDone:
		valEnd := p
		for valEnd > valStart && (body[valEnd-1] == ' ' || body[valEnd-1] == '\t' || body[valEnd-1] == '\r') {
			valEnd--
		}
		// Advance to the next line.
		for p < len(body) && body[p] != '\n' {
			p++
		}
		lineEnd := p
		if lineEnd < len(body) {
			lineEnd++
		}
		out = append(out, param{key: key, valStart: valStart, valEnd: valEnd, lineStart: lineStart, lineEnd: lineEnd})
		i = p + 1
	}
	return out
}

// bareValue strips matching quotes from a value token.
func bareValue(v string) string {
	if len(v) >= 2 {
		if (v[0] == '\'' && v[len(v)-1] == '\'') || (v[0] == '"' && v[len(v)-1] == '"') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

// quoteLike renders newVal with the quoting the old token used.
func quoteLike(old, newVal string) string {
	if len(old) >= 2 && (old[0] == '\'' || old[0] == '"') {
		q := string(old[0])
		return q + newVal + q
	}
	return newVal
}

// needsPriorityQuoting reports whether spec contains characters (such as
// spaces, commas, semicolons, or parentheses in conditional latency specs)
// that must be quoted inside a `[priority: ...]` annotation to parse cleanly.
func needsPriorityQuoting(spec string) bool {
	if spec == "" {
		return true
	}
	for i := 0; i < len(spec); i++ {
		c := spec[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '-' {
			continue
		}
		return true
	}
	return false
}

// ConflictError reports that the value in the file is not what the caller
// expected: somebody edited the config after the panel read it. Handlers map it to
// 409 so the panel can tell the user to reload instead of silently overwriting.
type ConflictError struct {
	Area     string
	Current  string
	Expected string
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("%s conflict: config says %q, request expected %q", e.Area, e.Current, e.Expected)
}

// expectOK reports whether a compare-and-swap precondition holds. A nil expect
// means "do not check" (scripts that do not track the old value).
func expectOK(area string, expect *string, current string) error {
	if expect == nil || *expect == current {
		return nil
	}
	return &ConflictError{Area: area, Current: current, Expected: *expect}
}

// PatchRedirect rewrites (or inserts) the `redirect:` value of a group,
// preserving everything else in the file byte for byte.
func PatchRedirect(text, group, target string, expect *string) (string, error) {
	if strings.ContainsAny(target, "\n\r'\"#{}") {
		return "", syntaxErrorf("invalid redirect target %q", target)
	}
	start, end, err := groupBody(text, group)
	if err != nil {
		return "", err
	}
	body := text[start:end]
	params := bodyParams(body)
	for _, p := range params {
		if p.key != "redirect" {
			continue
		}
		old := body[p.valStart:p.valEnd]
		if err := expectOK("redirect", expect, bareValue(old)); err != nil {
			return "", err
		}
		if target == "" {
			// Clearing a redirect removes the `redirect:` line rather than
			// writing an invalid empty `redirect: \n`.
			patched := body[:p.lineStart] + body[p.lineEnd:]
			return text[:start] + patched + text[end:], nil
		}
		patched := body[:p.valStart] + quoteLike(old, target) + body[p.valEnd:]
		return text[:start] + patched + text[end:], nil
	}
	if err := expectOK("redirect", expect, ""); err != nil {
		return "", err
	}
	if target == "" {
		// Already has no redirect; nothing to insert.
		return text, nil
	}
	// No redirect param yet: insert one as the first line of the block, using
	// the indentation of the block's existing content.
	indent := indentOf(body, "    ")
	// Insert as the first line of the block. A body that already starts with a
	// newline keeps its layout; an inline or empty body gains one line.
	line := indent + "redirect: " + target + "\n"
	if strings.HasPrefix(body, "\n") {
		return text[:start] + "\n" + line + body[1:] + text[end:], nil
	}
	closeIndent := indent
	if len(closeIndent) >= 2 {
		closeIndent = closeIndent[:len(closeIndent)-2]
	}
	return text[:start] + "\n" + line + closeIndent + body + text[end:], nil
}

// annotationSpans returns the [start,end) byte ranges of the (...) bracket
// groups in a filter value, outermost only.
func annotationSpans(val string) [][2]int {
	var out [][2]int
	i := 0
	for i < len(val) {
		switch val[i] {
		case '\'', '"':
			i = skipQuoted(val, i)
			continue
		case '#':
			return out
		case '[':
			j := i + 1
			depth := 1
			for j < len(val) && depth > 0 {
				switch val[j] {
				case '\'', '"':
					j = skipQuoted(val, j)
					continue
				case '#':
					for j < len(val) && val[j] != '\n' {
						j++
					}
					continue
				case '[':
					depth++
				case ']':
					depth--
				}
				j++
			}
			if depth == 0 {
				out = append(out, [2]int{i, j})
			}
			i = j
			continue
		}
		i++
	}
	return out
}

// PatchPriority rewrites the `[priority: ...]` annotation of the lineIndex-th
// `filter:` line of a group, appending the annotation when the line has none.
// An empty spec removes the annotation instead (a line with none is left as is),
// which is how the panel's "not set" state is saved.
func PatchPriority(text, group string, lineIndex int, spec string, expect *string) (string, error) {
	if strings.ContainsAny(spec, "\n\r'\"#{}[]") {
		return "", syntaxErrorf("invalid priority spec %q", spec)
	}
	if lineIndex < 0 {
		return "", syntaxErrorf("negative filter index %d", lineIndex)
	}
	start, end, err := groupBody(text, group)
	if err != nil {
		return "", err
	}
	body := text[start:end]

	var filters []param
	for _, p := range bodyParams(body) {
		if p.key == "filter" {
			filters = append(filters, p)
		}
	}
	if lineIndex >= len(filters) {
		return "", syntaxErrorf("group %q has %d filter lines, index %d requested", group, len(filters), lineIndex)
	}
	f := filters[lineIndex]
	val := body[f.valStart:f.valEnd]

	// Find the priority annotation inside any bracket group.
	spans := annotationSpans(val)
	for _, span := range spans {
		inner := val[span[0]:span[1]]
		// Scan for standalone `priority:` inside the annotation, skipping
		// quoted strings and `#...` comments so commented-out or quoted keys
		// are never matched or overwritten.
		for i := 1; i < len(inner)-1; {
			switch inner[i] {
			case '\'', '"':
				i = skipQuoted(inner, i)
				continue
			case '#':
				for i < len(inner)-1 && inner[i] != '\n' {
					i++
				}
				continue
			}
			if !strings.HasPrefix(inner[i:], "priority") || (i > 0 && isWordChar(inner[i-1])) {
				i++
				continue
			}
			abs := i
			after := abs + len("priority")
			for after < len(inner) && (inner[after] == ' ' || inner[after] == '\t') {
				after++
			}
			if after >= len(inner) || inner[after] != ':' {
				i = after
				continue
			}
			vStart := after + 1
			for vStart < len(inner) && (inner[vStart] == ' ' || inner[vStart] == '\t') {
				vStart++
			}
			vEnd := vStart
			if vEnd < len(inner) && (inner[vEnd] == '\'' || inner[vEnd] == '"') {
				vEnd = skipQuoted(inner, vEnd)
			} else {
				for vEnd < len(inner) && !strings.ContainsRune(" \t\r\n,#]", rune(inner[vEnd])) {
					vEnd++
				}
			}
			old := inner[vStart:vEnd]
			if err := expectOK("priority", expect, bareValue(old)); err != nil {
				return "", err
			}
			if spec == "" {
				// "" means "no priority": drop the key, and the whole annotation
				// when nothing else is in it. inner still carries its brackets,
				// so the key offsets shift by one.
				content := inner[1 : len(inner)-1]
				newContent := trimPriorityKey(content, abs-1, vEnd-1)
				var newVal string
				if strings.TrimSpace(strings.Trim(newContent, ",")) == "" {
					bracketStart := span[0]
					for bracketStart > 0 && (val[bracketStart-1] == ' ' || val[bracketStart-1] == '\t') {
						bracketStart--
					}
					newVal = val[:bracketStart] + val[span[1]:]
				} else {
					newVal = val[:span[0]] + "[" + newContent + "]" + val[span[1]:]
				}
				patched := body[:f.valStart] + newVal + body[f.valEnd:]
				return text[:start] + patched + text[end:], nil
			}
			rendered := quoteLike(old, spec)
			if rendered == spec && needsPriorityQuoting(spec) {
				rendered = "'" + spec + "'"
			}
			newInner := inner[:vStart] + rendered + inner[vEnd:]
			newVal := val[:span[0]] + newInner + val[span[1]:]
			patched := body[:f.valStart] + newVal + body[f.valEnd:]
			return text[:start] + patched + text[end:], nil
		}
	}

	if err := expectOK("priority", expect, ""); err != nil {
		return "", err
	}
	if spec == "" {
		// Clearing a line that has no annotation: nothing to do.
		return text, nil
	}
	// No priority annotation: insert into the existing annotation bracket if
	// present (the grammar only permits one [...] per filter declaration), or
	// append a new [priority: '...'] block otherwise.
	var newVal string
	if n := len(spans); n > 0 {
		last := spans[n-1]
		inner := val[last[0]+1 : last[1]-1]
		insertAt := last[1] - 1
		addition := "priority: '" + spec + "'"
		if strings.TrimSpace(inner) != "" {
			addition = ", " + addition
		}
		newVal = val[:insertAt] + addition + val[insertAt:]
	} else {
		newVal = val + " [priority: '" + spec + "']"
	}
	patched := body[:f.valStart] + newVal + body[f.valEnd:]
	return text[:start] + patched + text[end:], nil
}

// FilterLineCount reports how many `filter:` lines a group has (0 when the group
// is unknown or has no filters).
func FilterLineCount(text, group string) (int, error) {
	start, end, err := groupBody(text, group)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, p := range bodyParams(text[start:end]) {
		if p.key == "filter" {
			n++
		}
	}
	return n, nil
}

// trimPriorityKey removes the `priority: value` entry at [keyStart, valueEnd) from
// an annotation body, taking one neighbouring separator with it so the remaining
// entries stay well formed ("a: 1, priority: 2" -> "a: 1").
func trimPriorityKey(inner string, keyStart, valueEnd int) string {
	after := valueEnd
	for after < len(inner) && (inner[after] == ' ' || inner[after] == '\t') {
		after++
	}
	if after < len(inner) && inner[after] == ',' {
		after++
		for after < len(inner) && (inner[after] == ' ' || inner[after] == '\t') {
			after++
		}
		return inner[:keyStart] + inner[after:]
	}
	before := keyStart
	for before > 0 && (inner[before-1] == ' ' || inner[before-1] == '\t') {
		before--
	}
	if before > 0 && inner[before-1] == ',' {
		before--
		for before > 0 && (inner[before-1] == ' ' || inner[before-1] == '\t') {
			before--
		}
		return inner[:before] + inner[valueEnd:]
	}
	return inner[:keyStart] + inner[valueEnd:]
}

// FilterLineValue returns the raw text of the lineIndex-th `filter:` value of a
// group, or an error when the group has no such line.
func FilterLineValue(text, group string, lineIndex int) (string, error) {
	start, end, err := groupBody(text, group)
	if err != nil {
		return "", err
	}
	body := text[start:end]
	n := 0
	for _, p := range bodyParams(body) {
		if p.key != "filter" {
			continue
		}
		if n == lineIndex {
			val := body[p.valStart:p.valEnd]
			// The annotation is not part of the expression: the daemon parses it
			// separately, so comparing it here would only add noise.
			if spans := annotationSpans(val); len(spans) > 0 {
				val = val[:spans[0][0]]
			}
			return strings.TrimSpace(val), nil
		}
		n++
	}
	return "", syntaxErrorf("group %q has %d filter lines, index %d requested", group, n, lineIndex)
}

// NormalizeFilterLine makes two renderings of the same filter expression
// comparable: whitespace outside quotes and the quoting itself are dropped, so
// `name(regex:'x') && subtag(s)` equals `name(regex:x)&&subtag(s)`.
//
// The two sides come from different places, and they quote differently: the file
// holds whatever the user wrote (`name(regex:'a\|b')`, single quotes = raw), while
// the daemon reports the parsed value re-quoted with strconv.Quote
// (`name(regex: "a\\|b")`, which escapes the backslash). Comparing the raw text
// would then call a line "changed" the moment a value needs escaping -- observed as
// `filter line conflict` on a second priority write-back. Double-quoted values are
// therefore unescaped before comparing; single-quoted ones stay raw.
func NormalizeFilterLine(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\'':
			// 单引号: 内容原样 (config 里单引号不做转义)
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				b.WriteString(s[i+1:])
				return b.String()
			}
			b.WriteString(s[i+1 : i+1+j])
			i += j + 1
		case '"':
			// 双引号: strconv.Quote 的产物, 反转义后再比较
			j := i + 1
			for j < len(s) {
				if s[j] == '\\' {
					j += 2
					continue
				}
				if s[j] == '"' {
					break
				}
				j++
			}
			if j >= len(s) {
				b.WriteString(s[i+1:])
				return b.String()
			}
			if unquoted, err := strconv.Unquote(s[i : j+1]); err == nil {
				b.WriteString(unquoted)
			} else {
				b.WriteString(s[i+1 : j])
			}
			i = j
		case ' ', '\t', '\n', '\r':
			// skip
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// HasGroup reports whether text defines a group with this name.
func HasGroup(text, group string) bool {
	_, _, _, _, _, hasChild, err := findSectionChild(text, "group", group)
	return err == nil && hasChild
}

// staticEntryLines renders the fields of the `dns.static` entry body (a, aaaa,
// txt, ttl) with the given indent. Empty lists are skipped, so an entry with no records renders as a
// ttl-only block: that is how a "clear" is persisted (the block must stay, since
// dns.routing may reference it as an upstream).
func staticEntryLines(entry StaticEntry, indent string) string {
	var b strings.Builder
	write := func(key string, values []string) {
		var clean []string
		for _, v := range values {
			v = strings.TrimSpace(v)
			if v == "" || strings.ContainsAny(v, "\n\r") {
				continue
			}
			clean = append(clean, strings.ReplaceAll(v, "'", ""))
		}
		if len(clean) == 0 {
			return
		}
		// A []string field is parsed from ONE comma-separated value, and the
		// parser splits without trimming, so the separator must not carry a space:
		// "a, b" would yield the second address with a leading space.
		b.WriteString(indent + key + ": '" + strings.Join(clean, ",") + "'\n")
	}
	write("a", entry.A)
	write("aaaa", entry.AAAA)
	write("txt", entry.TXT)
	if entry.TTL > 0 {
		b.WriteString(indent + "ttl: " + strconv.FormatUint(uint64(entry.TTL), 10) + "\n")
	}
	return b.String()
}

// indentOf returns the leading whitespace of the first line in body that has
// content, defaulting to fallback.
func indentOf(body, fallback string) string {
	for line := range strings.SplitSeq(body, "\n") {
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" || trimmed == "\r" {
			continue
		}
		return line[:len(line)-len(trimmed)]
	}
	return fallback
}

// PatchStaticEntry writes one `static { <name> { ... } }` entry of the dns
// section: it replaces the entry's fields when it exists and inserts a whole
// block when it does not, leaving every other byte of the file alone. Creating
// the `static { }` block itself is supported when the dns section has none.
func PatchStaticEntry(text, name string, entry StaticEntry, expect *StaticEntry) (string, error) {
	if name == "" || strings.ContainsAny(name, " \t\n\r{}#\"'") {
		return "", syntaxErrorf("invalid static entry name %q", name)
	}
	dnsStart, dnsEnd, staticStart, staticEnd, hasDNS, hasStatic, err := findSectionChild(text, "dns", "static")
	if err != nil {
		return "", err
	}
	if !hasDNS {
		return "", syntaxErrorf("config has no dns section; declare one before adding static entries")
	}

	if !hasStatic {
		dnsBody := text[dnsStart:dnsEnd]
		if expect != nil && !sameStaticEntry(StaticEntry{}, *expect) {
			return "", &ConflictError{
				Area:     "static",
				Current:  staticEntrySignature(StaticEntry{}),
				Expected: staticEntrySignature(*expect),
			}
		}
		// No static block yet: append one at the end of the dns body.
		dnsIndent := indentOf(dnsBody, "  ")
		entryIndent := dnsIndent + "  "
		fieldIndent := entryIndent + "  "
		block := dnsIndent + "static {\n" +
			entryIndent + name + " {\n" +
			staticEntryLines(entry, fieldIndent) +
			entryIndent + "}\n" +
			dnsIndent + "}"
		insertAt := len(strings.TrimRight(dnsBody, " \t\r\n"))
		patched := dnsBody[:insertAt] + "\n" + block + dnsBody[insertAt:]
		return text[:dnsStart] + patched + text[dnsEnd:], nil
	}
	staticBody := text[staticStart:staticEnd]
	entryIndent := indentOf(staticBody, "    ")

	entryStart, entryEnd, found, err := findNamedBlockRange(staticBody, 0, name)
	if err != nil {
		return "", err
	}
	if found {
		cur := parseStaticEntry(staticBody[entryStart:entryEnd])
		if expect != nil && !sameStaticEntry(cur, *expect) {
			return "", &ConflictError{
				Area:     "static",
				Current:  staticEntrySignature(cur),
				Expected: staticEntrySignature(*expect),
			}
		}
		// Replace the entry's fields in place, keeping its braces and position.
		fieldIndent := indentOf(staticBody[entryStart:entryEnd], entryIndent+"  ")
		body := "\n" + staticEntryLines(entry, fieldIndent) + entryIndent
		patched := staticBody[:entryStart] + body + staticBody[entryEnd:]
		return text[:staticStart] + patched + text[staticEnd:], nil
	}

	if expect != nil && !sameStaticEntry(StaticEntry{}, *expect) {
		return "", &ConflictError{
			Area:     "static",
			Current:  "(absent)",
			Expected: staticEntrySignature(*expect),
		}
	}
	// Append a new entry block at the end of the static body: keep the trailing
	// whitespace (it is the closing brace's indentation) and add exactly one line.
	fieldIndent := entryIndent + "  "
	block := entryIndent + name + " {\n" +
		staticEntryLines(entry, fieldIndent) +
		entryIndent + "}"
	insertAt := len(strings.TrimRight(staticBody, " \t\r\n"))
	suffix := staticBody[insertAt:]
	if suffix == "" {
		suffix = "\n" + indentOf(text[dnsStart:dnsEnd], "  ")
	}
	patched := staticBody[:insertAt] + "\n" + block + suffix
	return text[:staticStart] + patched + text[staticEnd:], nil
}

// parseStaticEntry reads the fields of one `static { name { ... } }` block, so a
// compare-and-swap can check what the file currently says.
func parseStaticEntry(block string) StaticEntry {
	var out StaticEntry
	for _, p := range bodyParams(block) {
		val := bareValue(block[p.valStart:p.valEnd])
		switch p.key {
		case "a":
			out.A = splitCSV(val)
		case "aaaa":
			out.AAAA = splitCSV(val)
		case "txt":
			out.TXT = splitCSV(val)
		case "ttl":
			if n, err := strconv.ParseUint(val, 10, 32); err == nil {
				out.TTL = uint32(n)
			}
		}
	}
	return out
}

// splitCSV mirrors how the config parser reads a []string field: one comma
// separated value, split without trimming.
func splitCSV(v string) []string {
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

// sameStaticEntry compares two entries order-insensitively (the parser keeps the
// order the file lists, which is not meaningful for the panel).
func sameStaticEntry(a, b StaticEntry) bool {
	return staticEntrySignature(a) == staticEntrySignature(b)
}

// staticEntrySignature is the canonical, comparable rendering used in messages.
func staticEntrySignature(e StaticEntry) string {
	sorted := func(in []string) string {
		if len(in) == 0 {
			return ""
		}
		cp := append([]string(nil), in...)
		sort.Strings(cp)
		return strings.Join(cp, ",")
	}
	return fmt.Sprintf("a=%s aaaa=%s txt=%s ttl=%d",
		sorted(e.A), sorted(e.AAAA), sorted(e.TXT), e.TTL)
}
