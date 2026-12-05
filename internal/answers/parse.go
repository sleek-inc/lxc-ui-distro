package answers

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Source says where an answer came from.
type Source struct {
	// Name is what the user sees: "cloud-init", "CIDATA" or "prompt".
	Name string
	// File is the path that was read, empty for a prompt.
	File string
}

func (s Source) String() string {
	if s.File == "" {
		return s.Name
	}
	return s.Name + " " + s.File
}

// Problem is one thing wrong with the answers. The installer collects every
// problem before it reports, so a user fixes the whole file in one pass.
type Problem struct {
	// Field is the schema path, empty for a problem with the whole file.
	Field  string
	Source Source
	// Line is 1-based, 0 when the problem has no line (a missing field).
	Line int
	Msg  string
}

func (p Problem) Error() string {
	var b strings.Builder
	if p.Line > 0 {
		fmt.Fprintf(&b, "line %d: ", p.Line)
	}
	if p.Field != "" {
		fmt.Fprintf(&b, "%s: ", p.Field)
	}
	b.WriteString(p.Msg)
	return b.String()
}

// Doc is the lxcui block of one source.
type Doc struct {
	Source Source
	// Nodes maps a field path to its YAML value.
	Nodes map[string]*yaml.Node
	// Problems found while reading this source.
	Problems []Problem
}

// Has reports whether the document gives a value for path.
func (d *Doc) Has(path string) bool {
	_, ok := d.Nodes[path]
	return ok
}

// Empty reports whether the document holds no answers at all.
func (d *Doc) Empty() bool { return len(d.Nodes) == 0 }

const cloudConfigHeader = "#cloud-config"

// Parse reads one #cloud-config document. A document with no "lxcui:" key
// gives an empty Doc and no problem: provider user-data written for some other
// purpose is not an install answers file. Everything wrong inside the lxcui
// block is a problem: unknown keys are errors, not ignored.
func Parse(src Source, data []byte) *Doc {
	d := &Doc{Source: src, Nodes: map[string]*yaml.Node{}}
	add := func(field string, line int, format string, a ...any) {
		d.Problems = append(d.Problems, Problem{Field: field, Source: src, Line: line, Msg: fmt.Sprintf(format, a...)})
	}

	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	first, _, _ := bytes.Cut(data, []byte("\n"))
	if strings.TrimRight(string(first), " \t\r") != cloudConfigHeader {
		// Not cloud-config (a shell script, MIME, empty): nothing for us,
		// unless it plainly tries to be an answers file.
		if bytes.Contains(data, []byte("\nlxcui:")) || bytes.HasPrefix(data, []byte("lxcui:")) {
			add("", 1, "the file has an lxcui: block but does not start with %q", cloudConfigHeader)
		}
		return d
	}

	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		add("", yamlErrLine(err), "not valid YAML: %v", err)
		return d
	}
	if len(root.Content) == 0 {
		return d
	}
	top := root.Content[0]
	if top.Kind != yaml.MappingNode {
		add("", top.Line, "the document is not a mapping of keys")
		return d
	}
	var block *yaml.Node
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value == "lxcui" {
			if block != nil {
				add("", top.Content[i].Line, "lxcui: appears twice")
				return d
			}
			block = top.Content[i+1]
		}
	}
	if block == nil {
		return d
	}
	if block.Kind != yaml.MappingNode {
		add("", block.Line, "lxcui: must hold keys, such as console: and admin:")
		return d
	}
	d.walk("", block, add)
	return d
}

func (d *Doc) walk(prefix string, m *yaml.Node, add func(string, int, string, ...any)) {
	seen := map[string]bool{}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		path := k.Value
		if prefix != "" {
			path = prefix + "." + k.Value
		}
		if seen[k.Value] {
			add(path, k.Line, "the key appears twice")
			continue
		}
		seen[k.Value] = true
		if v.Kind == yaml.AliasNode {
			add(path, k.Line, "YAML aliases are not accepted in answers")
			continue
		}
		if branches[path] {
			if v.Kind != yaml.MappingNode {
				add(path, v.Line, "must hold keys, not a single value")
				continue
			}
			d.walk(path, v, add)
			continue
		}
		f, ok := fieldByPath[path]
		if !ok && passwordKeys[k.Value] {
			add(path, k.Line, "passwords are not accepted: the admin logs in with SSH keys only and has passwordless sudo")
			continue
		}
		if !ok {
			add(path, k.Line, "unknown key%s", suggest(path))
			continue
		}
		switch f.Kind {
		case List:
			if v.Kind != yaml.SequenceNode {
				add(path, v.Line, "must be a list")
				continue
			}
			bad := false
			for _, e := range v.Content {
				if e.Kind != yaml.ScalarNode {
					add(path, e.Line, "list entries must be single values")
					bad = true
				}
			}
			if bad {
				continue
			}
		default:
			if v.Kind != yaml.ScalarNode {
				add(path, v.Line, "must be a single value")
				continue
			}
			if v.Tag == "!!null" {
				// "key:" with nothing after it reads as null; treat
				// it as absent rather than as the text "null".
				add(path, v.Line, "has no value")
				continue
			}
		}
		d.Nodes[path] = v
	}
}

// passwordKeys get their own message: there is no admin password to set.
var passwordKeys = map[string]bool{
	"password": true, "password_hash": true, "passwd": true, "hashed_passwd": true, "plain_text_passwd": true,
}

// suggest names known keys that start like path, for a hint on typos.
func suggest(path string) string {
	parent := ""
	if i := strings.LastIndexByte(path, '.'); i >= 0 {
		parent = path[:i+1]
	}
	var names []string
	for p := range fieldByPath {
		if strings.HasPrefix(p, parent) {
			rest := strings.TrimPrefix(p, parent)
			if j := strings.IndexByte(rest, '.'); j >= 0 {
				rest = rest[:j]
			}
			names = append(names, rest)
		}
	}
	sort.Strings(names)
	names = dedupe(names)
	if len(names) == 0 {
		return ""
	}
	return "; known keys here: " + strings.Join(names, ", ")
}

func dedupe(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

func yamlErrLine(err error) int {
	var line int
	if _, e := fmt.Sscanf(err.Error(), "yaml: line %d:", &line); e == nil {
		return line
	}
	return 0
}
