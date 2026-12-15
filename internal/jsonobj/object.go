// Package jsonobj decodes protocol objects without silently replacing duplicate fields.
// Call Parse again for every nested object whose fields affect a decision.
package jsonobj

import (
	"bytes"
	"encoding/json"
	"unicode/utf8"
)

type Object map[string]json.RawMessage

func Parse(data []byte) (Object, bool) {
	if !utf8.Valid(data) || !json.Valid(data) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	obj := Object{}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || obj[name] != nil {
			return nil, false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, false
		}
		obj[name] = value
	}
	return obj, true
}
func (o Object) String(k string) string {
	var v string
	if json.Unmarshal(o[k], &v) != nil {
		return ""
	}
	return v
}
