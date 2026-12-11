package tui

import (
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/alecthomas/chroma/v2"
	"github.com/alecthomas/chroma/v2/lexers"
)

// syntaxClass is what a run of preview text is, for colouring.
type syntaxClass uint8

const (
	synText syntaxClass = iota
	synKeyword
	synTag
	synAttr
	synString
	synNumber
	synComment
	synPunct
	synKey // the name inside a property list's <key>
)

// span is a run of preview text of one class.
type span struct {
	text  string
	class syntaxClass
}

// lexerFor picks a lexer from how the text starts, then from the file name.
// Property lists and most of Apple's XML files do not have an XML extension.
func lexerFor(name, text string) chroma.Lexer {
	start := strings.TrimLeft(text, "\ufeff \t\n")
	for _, prefix := range []string{"<?xml", "<plist", "<!DOCTYPE"} {
		if strings.HasPrefix(start, prefix) {
			return lexers.Get("xml")
		}
	}
	return lexers.Match(name)
}

// highlight splits each line into classed spans. It returns nil when no lexer
// fits the file or the text cannot be tokenised, and the preview stays plain.
func highlight(name string, lines []string) [][]span {
	text := strings.Join(lines, "\n")
	lexer := lexerFor(name, text)
	if lexer == nil {
		return nil
	}
	tokens, err := chroma.Tokenise(chroma.Coalesce(lexer), nil, text)
	if err != nil {
		return nil
	}
	plistKeys := lexer.Config().Name == "XML"
	out := make([][]span, 1, len(lines))
	inKey := false
	for _, token := range tokens {
		class := classOf(token.Type)
		if plistKeys && class == synTag {
			inKey = strings.TrimSuffix(token.Value, ">") == "<key"
		} else if inKey && class == synText {
			class = synKey
		}
		for i, part := range strings.Split(token.Value, "\n") {
			if i > 0 {
				out = append(out, nil)
			}
			if part != "" {
				out[len(out)-1] = append(out[len(out)-1], span{part, class})
			}
		}
	}
	// A lexer may add a final newline; the preview's own line count wins.
	if len(out) < len(lines) {
		return nil
	}
	return out[:len(lines)]
}

func classOf(t chroma.TokenType) syntaxClass {
	switch {
	case t == chroma.NameTag:
		return synTag
	case t == chroma.NameAttribute:
		return synAttr
	case t.InCategory(chroma.Comment):
		return synComment
	case t.InCategory(chroma.Keyword):
		return synKeyword
	case t.InSubCategory(chroma.LiteralString):
		return synString
	case t.InSubCategory(chroma.LiteralNumber):
		return synNumber
	case t.InCategory(chroma.Operator) || t.InCategory(chroma.Punctuation):
		return synPunct
	}
	return synText
}

func (s exploreStyles) syntax(class syntaxClass) lipgloss.Style {
	switch class {
	case synKey:
		return fg(s.accent).Bold(true)
	case synKeyword:
		return fg(s.accent)
	case synTag:
		return fg(s.folder)
	case synAttr:
		return fg(s.accent2)
	case synString:
		return fg(s.good)
	case synNumber:
		return fg(s.archive)
	case synComment, synPunct:
		return fg(s.muted)
	case synText:
	}
	return fg(s.text)
}

// spanLine renders one highlighted line.
func (s exploreStyles) spanLine(spans []span) string {
	var line strings.Builder
	for _, sp := range spans {
		line.WriteString(s.syntax(sp.class).Render(printable(sp.text)))
	}
	return line.String()
}
