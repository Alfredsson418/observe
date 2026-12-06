package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// This file lets the settings file be JSON with comments (// and /* */) and
// trailing commas, and lets Save change values in it without losing the
// comments or the layout of anything it doesn't change.

// strip returns data with comments and trailing commas replaced by spaces,
// keeping newlines, so the result is plain JSON in which every byte is at
// the same offset and on the same line as in data. Text inside strings is
// left alone. An unterminated block comment runs to the end of data.
func strip(data []byte) []byte {
	out := bytes.Clone(data)
	blank := func(from, to int) {
		for i := from; i < to; i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	lastComma := -1 // a comma that may turn out to be trailing
	for i := 0; i < len(out); i++ {
		switch c := out[i]; {
		case c == '"':
			i = stringEnd(out, i) - 1
			lastComma = -1
		case c == '/' && i+1 < len(out) && out[i+1] == '/':
			end := bytes.IndexByte(out[i:], '\n')
			if end < 0 {
				end = len(out) - i
			}
			blank(i, i+end)
			i += end - 1
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			end := bytes.Index(out[i+2:], []byte("*/"))
			if end < 0 {
				end = len(out) - i
			} else {
				end += 4
			}
			blank(i, i+end)
			i += end - 1
		case c == ',':
			lastComma = i
		case c == '}' || c == ']':
			if lastComma >= 0 {
				out[lastComma] = ' '
			}
			lastComma = -1
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
		default:
			lastComma = -1
		}
	}
	return out
}

// stringEnd returns the offset just after the JSON string that starts with
// the quote at s[i], or len(s) if it never ends.
func stringEnd(s []byte, i int) int {
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case '"':
			return j + 1
		}
	}
	return len(s)
}

// skipSpace returns the offset of the first byte at or after i in s that
// isn't JSON whitespace.
func skipSpace(s []byte, i int) int {
	for i < len(s) && strings.IndexByte(" \t\r\n", s[i]) >= 0 {
		i++
	}
	return i
}

// valueEnd returns the offset just after the JSON value starting at s[i],
// which must be valid stripped JSON.
func valueEnd(s []byte, i int) int {
	switch s[i] {
	case '"':
		return stringEnd(s, i)
	case '{', '[':
		depth := 0
		for j := i; j < len(s); j++ {
			switch s[j] {
			case '"':
				j = stringEnd(s, j) - 1
			case '{', '[':
				depth++
			case '}', ']':
				if depth--; depth == 0 {
					return j + 1
				}
			}
		}
		return len(s)
	}
	j := i
	for j < len(s) && strings.IndexByte(" \t\r\n,}]", s[j]) < 0 {
		j++
	}
	return j
}

// member is one "key": value pair of a JSON object, by offsets.
type member struct {
	key              string
	keyStart         int
	valStart, valEnd int
}

// members returns the members of the JSON object starting at s[i] and the
// offset of its closing brace. It returns an error if there is no object
// at i.
func members(s []byte, i int) ([]member, int, error) {
	if i >= len(s) || s[i] != '{' {
		return nil, 0, errors.New("expected an object")
	}
	var out []member
	j := skipSpace(s, i+1)
	for j < len(s) && s[j] != '}' {
		keyEnd := stringEnd(s, j)
		var key string
		if err := json.Unmarshal(s[j:keyEnd], &key); err != nil {
			return nil, 0, err
		}
		v := skipSpace(s, skipSpace(s, keyEnd)+1) // past the colon
		end := valueEnd(s, v)
		out = append(out, member{key, j, v, end})
		j = skipSpace(s, end)
		if j < len(s) && s[j] == ',' {
			j = skipSpace(s, j+1)
		}
	}
	return out, j, nil
}

// find returns where the value at path (a list of object keys) starts and
// ends in s, the stripped text of a settings file. ok is false if a key on
// the path is missing.
func find(s []byte, path []string) (start, end int, ok bool) {
	i := skipSpace(s, 0)
	for _, key := range path {
		ms, _, err := members(s, i)
		if err != nil {
			return 0, 0, false
		}
		found := false
		for _, m := range ms {
			if m.key == key {
				i, found = m.valStart, true
				break
			}
		}
		if !found {
			return 0, 0, false
		}
	}
	return i, valueEnd(s, i), true
}

// ordered is a JSON object that remembers the order of its keys.
type ordered struct {
	keys []string
	vals map[string]any
}

// decodeOrdered parses the JSON value in data into a tree of ordered
// objects, []any arrays, json.Number numbers, strings, bools and nils. It
// returns an error if data isn't valid JSON.
func decodeOrdered(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return decodeValue(dec)
}

// decodeValue reads the next value from dec into a tree, as decodeOrdered
// describes. It returns an error if the input isn't valid JSON.
func decodeValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch tok {
	case json.Delim('{'):
		o := ordered{vals: map[string]any{}}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return nil, err
			}
			v, err := decodeValue(dec)
			if err != nil {
				return nil, err
			}
			key := k.(string)
			if _, dup := o.vals[key]; !dup {
				o.keys = append(o.keys, key)
			}
			o.vals[key] = v
		}
		_, err = dec.Token()
		return o, err
	case json.Delim('['):
		a := []any{}
		for dec.More() {
			v, err := decodeValue(dec)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		_, err = dec.Token()
		return a, err
	}
	return tok, nil
}

// format returns v, a tree from decodeOrdered, as JSON text whose lines
// after the first start with indent. Objects of plain values are kept on one
// line, like the entries in default.json; anything bigger gets a line per
// member or element.
func format(v any, indent string) string {
	inner := indent + "  "
	switch v := v.(type) {
	case ordered:
		if len(v.keys) == 0 {
			return "{}"
		}
		parts := make([]string, len(v.keys))
		flat := true
		for i, k := range v.keys {
			key, _ := json.Marshal(k)
			parts[i] = string(key) + ": " + format(v.vals[k], inner)
			switch v.vals[k].(type) {
			case ordered, []any:
				flat = false
			}
		}
		if flat {
			return "{ " + strings.Join(parts, ", ") + " }"
		}
		return "{\n" + inner + strings.Join(parts, ",\n"+inner) + "\n" + indent + "}"
	case []any:
		if len(v) == 0 {
			return "[]"
		}
		parts := make([]string, len(v))
		for i, e := range v {
			parts[i] = format(e, inner)
		}
		return "[\n" + inner + strings.Join(parts, ",\n"+inner) + "\n" + indent + "]"
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// lineIndent returns the spaces and tabs that start the line holding s[i].
func lineIndent(s []byte, i int) string {
	start := bytes.LastIndexByte(s[:i], '\n') + 1
	end := start
	for end < len(s) && (s[end] == ' ' || s[end] == '\t') {
		end++
	}
	return string(s[start:end])
}

// patch returns text, a settings file, with its values changed to those in
// want (a tree from decodeOrdered). Only values that differ are rewritten:
// a changed bool or number is replaced on its own, an array as a whole, and
// keys missing from text are added at the end of their object. Comments and
// the layout of everything else are kept. Keys in text that want lacks are
// left alone. It returns an error if text isn't a valid settings file.
func patch(text []byte, want any) ([]byte, error) {
	have, err := decodeOrdered(strip(text))
	if err != nil {
		return nil, err
	}
	return patchAt(text, nil, have, want)
}

// patchAt changes the value at path in text from have to want, as patch
// describes, and returns the new text.
func patchAt(text []byte, path []string, have, want any) ([]byte, error) {
	h, hok := have.(ordered)
	w, wok := want.(ordered)
	if hok && wok {
		var err error
		for _, k := range w.keys {
			sub := append(slices.Clone(path), k)
			if hv, ok := h.vals[k]; ok {
				text, err = patchAt(text, sub, hv, w.vals[k])
			} else {
				text, err = insert(text, path, k, w.vals[k])
			}
			if err != nil {
				return nil, err
			}
		}
		return text, nil
	}
	if reflect.DeepEqual(have, want) {
		return text, nil
	}
	start, end, ok := find(strip(text), path)
	if !ok {
		return nil, fmt.Errorf("can't find %s in the file", strings.Join(path, "."))
	}
	return concat(text[:start], format(want, lineIndent(text, start)), text[end:]), nil
}

// insert adds "key": value as the last member of the object at path in
// text, indented like its other members, and returns the new text.
func insert(text []byte, path []string, key string, value any) ([]byte, error) {
	s := strip(text)
	start, _, ok := find(s, path)
	if !ok {
		return nil, fmt.Errorf("can't find %s in the file", strings.Join(path, "."))
	}
	ms, closing, err := members(s, start)
	if err != nil {
		return nil, err
	}
	k, _ := json.Marshal(key)
	if len(ms) == 0 {
		indent := lineIndent(text, start)
		inner := indent + "  "
		return concat(text[:start+1], "\n"+inner+string(k)+": "+format(value, inner)+"\n"+indent, text[closing:]), nil
	}
	last := ms[len(ms)-1]
	indent := lineIndent(text, last.keyStart)
	return concat(text[:last.valEnd], ",\n"+indent+string(k)+": "+format(value, indent), text[last.valEnd:]), nil
}

// concat returns a new slice holding a, then s, then b.
func concat(a []byte, s string, b []byte) []byte {
	out := make([]byte, 0, len(a)+len(s)+len(b))
	return append(append(append(out, a...), s...), b...)
}
