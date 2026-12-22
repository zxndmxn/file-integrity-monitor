package fim

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Linux names are bytes, JSON strings are text. A name that is not valid UTF-8
// also carries its exact bytes in a "_base64" field.
func pack(s string) (text, raw string) {
	if utf8.ValidString(s) {
		return s, ""
	}
	return string([]rune(s)), base64.StdEncoding.EncodeToString([]byte(s))
}

func unpack(text, raw string) (string, error) {
	if raw == "" {
		return text, nil
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	return string(b), err
}

type entryJSON struct {
	Path         string `json:"path"`
	PathBase64   string `json:"path_base64,omitempty"`
	Type         string `json:"type"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	Mode         string `json:"mode"`
	UID          uint32 `json:"uid"`
	GID          uint32 `json:"gid"`
	MTime        string `json:"mtime"`
	Target       string `json:"target"`
	TargetBase64 string `json:"target_base64,omitempty"`
}

// MarshalJSON writes every field every time, so the shape never changes.
func (e Entry) MarshalJSON() ([]byte, error) {
	j := entryJSON{Type: e.Type, SHA256: e.SHA256, Size: e.Size, Mode: e.Mode, UID: e.UID, GID: e.GID, MTime: e.MTime}
	j.Path, j.PathBase64 = pack(e.Path)
	j.Target, j.TargetBase64 = pack(e.Target)
	return json.Marshal(j)
}

// UnmarshalJSON rejects fields it does not know.
func (e *Entry) UnmarshalJSON(b []byte) error {
	var j entryJSON
	if err := strict(b, &j); err != nil {
		return err
	}
	p, err := unpack(j.Path, j.PathBase64)
	if err != nil {
		return err
	}
	t, err := unpack(j.Target, j.TargetBase64)
	if err != nil {
		return err
	}
	*e = Entry{Path: p, Type: j.Type, SHA256: j.SHA256, Size: j.Size, Mode: j.Mode, UID: j.UID, GID: j.GID, MTime: j.MTime, Target: t}
	return nil
}

type problemJSON struct {
	Path       string `json:"path"`
	PathBase64 string `json:"path_base64,omitempty"`
	Error      string `json:"error"`
}

func (p Problem) MarshalJSON() ([]byte, error) {
	j := problemJSON{Error: p.Error}
	j.Path, j.PathBase64 = pack(p.Path)
	return json.Marshal(j)
}

func (p *Problem) UnmarshalJSON(b []byte) error {
	var j problemJSON
	if err := strict(b, &j); err != nil {
		return err
	}
	s, err := unpack(j.Path, j.PathBase64)
	*p = Problem{s, j.Error}
	return err
}

func strict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

// SafeJSON escapes what encoding/json leaves raw but a terminal may act on:
// DEL, the C1 controls, bidi overrides and other unprintable characters. The
// decoded values are unchanged. b must be encoder output, where such
// characters can only be inside strings.
func SafeJSON(b []byte) []byte {
	var out bytes.Buffer
	for _, r := range string(b) {
		switch {
		case r == '\n' || unicode.IsPrint(r):
			out.WriteRune(r)
		case r > 0xFFFF:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&out, `\u%04x\u%04x`, hi, lo)
		default:
			fmt.Fprintf(&out, `\u%04x`, r)
		}
	}
	return out.Bytes()
}
