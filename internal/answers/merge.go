package answers

import (
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Value is one answer and where it came from.
type Value struct {
	Field  Field
	Source Source
	// Line is the 1-based line in Source.File, 0 for a prompt or default.
	Line int
	// Text holds a scalar; List holds a list.
	Text string
	List []string
	// ListLines holds the line of each list entry.
	ListLines []int
	// Default is true when no source had the field.
	Default bool
}

// Set is the merged answers, before prompting.
type Set struct {
	Values map[string]*Value
	// Unattended is true when at least one source held answers. An
	// unattended install never prompts for a missing or invalid field;
	// only a secret written as "prompt" is asked.
	Unattended bool
	Problems   []Problem
}

// DefaultSource marks a value no source gave.
var DefaultSource = Source{Name: "default"}

// PromptSource marks a value typed at the console.
var PromptSource = Source{Name: "prompt"}

// Merge takes each field from the first document that has it. Fields in a
// group come together from the first document that has any of them.
func Merge(docs ...*Doc) *Set {
	s := &Set{Values: map[string]*Value{}}
	groupFrom := map[string]*Doc{}
	for _, d := range docs {
		if d == nil {
			continue
		}
		s.Problems = append(s.Problems, d.Problems...)
		if !d.Empty() {
			s.Unattended = true
		}
	}
	for _, f := range Fields {
		var from *Doc
		if f.Group != "" {
			if g, ok := groupFrom[f.Group]; ok {
				from = g
			} else {
				for _, d := range docs {
					if d != nil && d.hasGroup(f.Group) {
						from = d
						break
					}
				}
				groupFrom[f.Group] = from
			}
		} else {
			for _, d := range docs {
				if d != nil && d.Has(f.Path) {
					from = d
					break
				}
			}
		}
		if from == nil || !from.Has(f.Path) {
			if f.Default != "" {
				s.Values[f.Path] = &Value{Field: f, Source: DefaultSource, Text: f.Default, Default: true}
			}
			continue
		}
		s.Values[f.Path] = valueOf(f, from.Source, from.Nodes[f.Path])
	}
	return s
}

func (d *Doc) hasGroup(g string) bool {
	for _, f := range Fields {
		if f.Group == g && d.Has(f.Path) {
			return true
		}
	}
	return false
}

func valueOf(f Field, src Source, n *yaml.Node) *Value {
	v := &Value{Field: f, Source: src, Line: n.Line}
	if f.Kind == List {
		for _, e := range n.Content {
			v.List = append(v.List, e.Value)
			v.ListLines = append(v.ListLines, e.Line)
		}
		return v
	}
	v.Text = n.Value
	return v
}

// Prompter asks for one field at the console.
type Prompter interface {
	// Ask returns the typed text. For a List field it returns one entry
	// per line until an empty line.
	Ask(f Field, def string) (text string, list []string, err error)
	// Tell shows a message, such as why an answer was refused.
	Tell(msg string)
}

// Checker checks one field's value on its own, without the network. A
// prompted value that fails is asked again.
type Checker func(v *Value) error

// ResolveOptions controls which optional questions are asked.
type ResolveOptions struct {
	// TPM is true when the machine has a TPM 2.0, so a TPM PIN is offered.
	TPM bool
	// Check is applied to every prompted value.
	Check Checker
	// MaxTries bounds how often one field is asked again.
	MaxTries int
}

// Resolve asks for what the sources did not give. Unattended, only secrets
// written as "prompt" are asked, and a missing required field is a problem.
// Interactive, every required field and every optional question is asked.
func (s *Set) Resolve(p Prompter, o ResolveOptions) {
	if o.MaxTries == 0 {
		o.MaxTries = 5
	}
	for _, f := range Fields {
		v := s.Values[f.Path]
		need := false
		switch {
		case v != nil && f.Kind == SecretKind && v.Text == PromptValue:
			need = true
		case v == nil && f.Required:
			if s.Unattended {
				s.Problems = append(s.Problems, Problem{Field: f.Path, Msg: "missing; an unattended install never asks, so add it to the answers file"})
				continue
			}
			need = true
		case !s.Unattended && (v == nil || v.Default) && s.interactiveAsks(f, o):
			need = true
		}
		if !need {
			continue
		}
		if p == nil {
			s.Problems = append(s.Problems, Problem{Field: f.Path, Source: sourceOf(v), Line: lineOf(v), Msg: "needs to be typed at the console, but there is no console"})
			continue
		}
		def := ""
		if v != nil && v.Default && v.Text != PromptValue {
			def = v.Text
		}
		var last error
		ok := false
		for try := 0; try < o.MaxTries; try++ {
			text, list, err := p.Ask(f, def)
			if err != nil {
				last = err
				break
			}
			nv := &Value{Field: f, Source: PromptSource, Text: text, List: list}
			if f.Kind == List {
				nv.ListLines = make([]int, len(list))
			}
			if text == "" && f.Kind != List && def != "" {
				nv.Text = def
			}
			if o.Check != nil {
				if err := o.Check(nv); err != nil {
					last = err
					p.Tell(err.Error())
					continue
				}
			}
			s.Values[f.Path] = nv
			ok = true
			break
		}
		if !ok {
			s.Problems = append(s.Problems, Problem{Field: f.Path, Source: PromptSource, Msg: fmt.Sprintf("no valid answer: %v", last)})
		}
	}
}

// interactiveAsks decides which defaulted fields the interactive installer
// asks about. The disk is chosen by the disk rules, which ask on their own
// when there is a real choice.
func (s *Set) interactiveAsks(f Field, o ResolveOptions) bool {
	switch f.Path {
	case "luks_passphrase", "network.mode":
		return true
	case "unlock.tpm_pin":
		return o.TPM
	case "network.address", "network.gateway", "network.dns":
		m := s.Values["network.mode"]
		return m != nil && m.Text == "static"
	}
	return false
}

func sourceOf(v *Value) Source {
	if v == nil {
		return Source{}
	}
	return v.Source
}

func lineOf(v *Value) int {
	if v == nil {
		return 0
	}
	return v.Line
}

// Get returns a field's text, or "" when absent.
func (s *Set) Get(path string) string {
	if v := s.Values[path]; v != nil {
		return v.Text
	}
	return ""
}

// Problem builds a problem that points at the given field.
func (s *Set) Problem(path string, format string, a ...any) Problem {
	v := s.Values[path]
	return Problem{Field: path, Source: sourceOf(v), Line: lineOf(v), Msg: fmt.Sprintf(format, a...)}
}

// ParseBool reads true/false, on/off, yes/no.
func ParseBool(s string) (bool, error) {
	switch strings.ToLower(s) {
	case "true", "on", "yes":
		return true, nil
	case "false", "off", "no":
		return false, nil
	}
	return false, fmt.Errorf("%q is not on or off", s)
}
