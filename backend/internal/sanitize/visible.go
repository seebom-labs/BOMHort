package sanitize

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

var visibleRuneMarker = regexp.MustCompile(`<U\+[0-9A-F]{4,6}>`)

// HiddenRune reports whether r is a non-printable, bidi-override, zero-width,
// variation-selector, or non-ASCII whitespace rune that can spoof displayed
// text while remaining invisible to readers.
func HiddenRune(r rune) bool {
	return r != '\n' && r != '\t' && (!unicode.IsGraphic(r) ||
		unicode.Is(unicode.Co, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) ||
		(unicode.Is(unicode.Zs, r) && r != ' ') ||
		unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) ||
		r == '\u034f' || r == '\u2800' || r == '\U0001d159' || r == '\U00016fe4')
}

// VisibleString replaces hidden or control runes (other than '\n' and '\t')
// with explicit <U+XXXX> markers while escaping colliding literal markers so
// VisibleString and RestoreVisibleString round-trip losslessly.
func VisibleString(s string) string {
	s = visibleRuneMarker.ReplaceAllStringFunc(s, func(marker string) string {
		if _, ok := visibleRuneValue(marker); ok {
			return "<U+003C>" + marker[1:]
		}
		return marker
	})
	var b strings.Builder
	for _, r := range s {
		if HiddenRune(r) {
			fmt.Fprintf(&b, "<U+%04X>", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// RestoreVisibleString reverses VisibleString, restoring escaped <U+XXXX>
// markers back to their original runes.
func RestoreVisibleString(s string) string {
	return visibleRuneMarker.ReplaceAllStringFunc(s, func(marker string) string {
		if r, ok := visibleRuneValue(marker); ok {
			return string(r)
		}
		return marker
	})
}

func visibleRuneValue(marker string) (rune, bool) {
	n, err := strconv.ParseUint(marker[3:len(marker)-1], 16, 32)
	if err != nil || n > unicode.MaxRune || n >= 0xd800 && n <= 0xdfff {
		return 0, false
	}
	r := rune(n)
	return r, (r == '<' || HiddenRune(r)) && fmt.Sprintf("<U+%04X>", r) == marker
}
