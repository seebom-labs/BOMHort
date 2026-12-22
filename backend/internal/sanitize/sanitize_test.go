package sanitize

import (
	"strings"
	"testing"
)

func TestLogParam(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "plain string unchanged",
			input:    "cluster-prod-1",
			expected: "cluster-prod-1",
		},
		{
			name:     "strips newlines and carriage returns",
			input:    "line1\r\nline2\nline3\r",
			expected: "line1line2line3",
		},
		{
			name:     "strips ANSI escapes, NUL, and C0 control characters",
			input:    "\x1b[31;1mCRITICAL\x1b[0m\x00\a\b\f\x7flog",
			expected: "[31;1mCRITICAL[0mlog",
		},
		{
			name:     "strips tab characters",
			input:    "col1\tcol2",
			expected: "col1col2",
		},
		{
			name:     "strips C1 control characters (U+0080 to U+009F)",
			input:    "a\u009b31mb",
			expected: "a31mb",
		},
		{
			name:     "strips C1 next-line character (U+0085)",
			input:    "line1\u0085line2",
			expected: "line1line2",
		},
		{
			name:     "preserves exact 200 characters without ellipsis",
			input:    strings.Repeat("a", 200),
			expected: strings.Repeat("a", 200),
		},
		{
			name:     "truncates strings exceeding 200 runes with ellipsis",
			input:    strings.Repeat("a", 205),
			expected: strings.Repeat("a", 200) + "...",
		},
		{
			name:     "unicode multi-byte safe truncation",
			input:    strings.Repeat("日", 210),
			expected: strings.Repeat("日", 200) + "...",
		},
		{
			name:     "ignores control characters when counting rune bounds",
			input:    strings.Repeat("\n", 50) + strings.Repeat("x", 200),
			expected: strings.Repeat("x", 200),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := LogParam(tt.input)
			if got != tt.expected {
				t.Errorf("LogParam(%q) = %q, want %q", tt.input, got, tt.expected)
			}
		})
	}
}

func TestVisibleStringRoundTrip(t *testing.T) {
	for _, r := range []rune{
		'\ufe00', '\ufe0f', '\U000e0100', '\U000e01ef', '\u034f', '\u3164', '\u115f', '\u1160',
		'\uffa0', '\u2800', '\ue000', '\u2028', '\u2029', '\U000e0002', '\u200b', '\u200c', '\u200d',
		'\u202e', '\x1b', '\u00a0', '\u2003', '\U0001d159', '\U00016fe4',
	} {
		if got := VisibleString(string(r)); !strings.HasPrefix(got, "<U+") {
			t.Errorf("hidden rune %U remains as %q", r, got)
		}
	}
	for _, s := range []string{
		"\ufe00\ufe0f\U000e0100\U000e01ef\u034f\u3164\u115f\u1160\uffa0\u2800",
		"\ue000\u2028\u2029\U000e0002\u200b\u200c\u200d\u202e\x1b\U0001d159\U00016fe4",
		"literal <U+200B>, < and \t\n café فارسی 👩💻",
	} {
		got := VisibleString(s)
		if RestoreVisibleString(got) != s {
			t.Errorf("round trip %q -> %q -> %q", s, got, RestoreVisibleString(got))
		}
		for _, r := range got {
			if HiddenRune(r) {
				t.Errorf("VisibleString(%q) retains hidden rune %U", s, r)
			}
		}
	}
	if got := VisibleString("versions >= 1.0, < 2.0"); got != "versions >= 1.0, < 2.0" {
		t.Errorf("ordinary angle brackets changed: %q", got)
	}
	if got := VisibleString("literal <U+0041> and <U+200B>"); got != "literal <U+0041> and <U+003C>U+200B>" {
		t.Errorf("marker escaping = %q", got)
	}
	if got := VisibleString("a\tb\nc"); got != "a\tb\nc" {
		t.Errorf("whitespace changed: %q", got)
	}
}
