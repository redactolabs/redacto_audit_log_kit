// Package pyjson writes values the way CPython's json and str do, so the Go kit
// signs, stringifies and quotes exactly as the Python kit.
package pyjson

import (
	"bytes"
	"encoding"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const hexDigits = "0123456789abcdef"

type escaping int

const (
	keepUnicode escaping = iota
	escapeNonASCII
)

// AppendString appends s as json.dumps(ensure_ascii=False) writes it.
func AppendString(buf []byte, s string) []byte {
	return appendString(buf, s, keepUnicode)
}

// AppendASCIIString appends s as json.dumps writes it by default: every rune above
// 0x7e becomes \uXXXX (a surrogate pair above 0xffff).
func AppendASCIIString(buf []byte, s string) []byte {
	return appendString(buf, s, escapeNonASCII)
}

// Float formats f as Python's str(float).
func Float(f float64) string {
	switch {
	case math.IsNaN(f):
		return "nan"
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	}
	scientific := strconv.FormatFloat(f, 'e', -1, 64)
	exponent, err := strconv.Atoi(scientific[strings.IndexByte(scientific, 'e')+1:])
	if err != nil || exponent < -4 || exponent >= 16 {
		return scientific
	}
	plain := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(plain, ".") {
		plain += ".0"
	}
	return plain
}

// Datetime formats t as Python's str(datetime) for an aware datetime.
func Datetime(t time.Time) string {
	out := t.Format("2006-01-02 15:04:05")
	if micros := t.Nanosecond() / int(time.Microsecond); micros != 0 {
		out += fmt.Sprintf(".%06d", micros)
	}
	_, offset := t.Zone()
	sign := "+"
	if offset < 0 {
		sign, offset = "-", -offset
	}
	out += fmt.Sprintf("%s%02d:%02d", sign, offset/3600, offset/60%60)
	if offset%60 != 0 {
		out += fmt.Sprintf(":%02d", offset%60)
	}
	return out
}

// AppendValue appends v as json.dumps(v, default=str, ensure_ascii=False,
// separators=(",", ":"), sort_keys=True) writes it.
func AppendValue(buf []byte, v any) []byte {
	rv := reflect.ValueOf(v)
	for rv.IsValid() && (rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface) {
		if rv.IsNil() {
			return append(buf, "null"...)
		}
		rv = rv.Elem()
	}
	if !rv.IsValid() {
		return append(buf, "null"...)
	}
	v = rv.Interface()
	switch x := v.(type) {
	case time.Time:
		return AppendString(buf, Datetime(x))
	case json.Number:
		return appendNumber(buf, x)
	case json.Marshaler, encoding.TextMarshaler:
		return appendMarshaled(buf, v)
	case fmt.Stringer:
		return AppendString(buf, x.String())
	}
	switch rv.Kind() {
	case reflect.Bool:
		return strconv.AppendBool(buf, rv.Bool())
	case reflect.String:
		return AppendString(buf, rv.String())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.AppendInt(buf, rv.Int(), 10)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return strconv.AppendUint(buf, rv.Uint(), 10)
	case reflect.Float32, reflect.Float64:
		return appendFloat(buf, rv.Float())
	case reflect.Map:
		return appendMap(buf, rv)
	case reflect.Slice, reflect.Array:
		return appendArray(buf, rv)
	default:
		return appendMarshaled(buf, v)
	}
}

func appendString(buf []byte, s string, mode escaping) []byte {
	buf = append(buf, '"')
	for _, r := range s {
		switch r {
		case '"':
			buf = append(buf, '\\', '"')
		case '\\':
			buf = append(buf, '\\', '\\')
		case '\n':
			buf = append(buf, '\\', 'n')
		case '\r':
			buf = append(buf, '\\', 'r')
		case '\t':
			buf = append(buf, '\\', 't')
		case '\b':
			buf = append(buf, '\\', 'b')
		case '\f':
			buf = append(buf, '\\', 'f')
		default:
			switch {
			case r < 0x20:
				buf = appendUnicodeEscape(buf, r)
			case mode == keepUnicode || r <= 0x7e:
				buf = append(buf, string(r)...)
			case r > 0xffff:
				r1, r2 := utf16.EncodeRune(r)
				buf = appendUnicodeEscape(appendUnicodeEscape(buf, r1), r2)
			default:
				buf = appendUnicodeEscape(buf, r)
			}
		}
	}
	return append(buf, '"')
}

func appendUnicodeEscape(buf []byte, r rune) []byte {
	return append(buf, '\\', 'u', hexDigits[(r>>12)&0xf], hexDigits[(r>>8)&0xf], hexDigits[(r>>4)&0xf], hexDigits[r&0xf])
}

func appendMap(buf []byte, rv reflect.Value) []byte {
	if rv.IsNil() {
		return append(buf, "null"...)
	}
	switch rv.Type().Key().Kind() {
	case reflect.String:
		return appendObject(buf, rv)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return appendIntKeyObject(buf, rv)
	default:
		return appendMarshaled(buf, rv.Interface())
	}
}

func appendArray(buf []byte, rv reflect.Value) []byte {
	if rv.Kind() == reflect.Slice && rv.IsNil() {
		return append(buf, "null"...)
	}
	buf = append(buf, '[')
	for i := range rv.Len() {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = AppendValue(buf, rv.Index(i).Interface())
	}
	return append(buf, ']')
}

func appendObject(buf []byte, rv reflect.Value) []byte {
	keys := rv.MapKeys()
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	buf = append(buf, '{')
	for i, k := range keys {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = AppendString(buf, k.String())
		buf = append(buf, ':')
		buf = AppendValue(buf, rv.MapIndex(k).Interface())
	}
	return append(buf, '}')
}

// appendIntKeyObject writes a map with integer keys as json.dumps(sort_keys=True)
// does: keys in numeric order, written as strings.
func appendIntKeyObject(buf []byte, rv reflect.Value) []byte {
	keys := rv.MapKeys()
	signed := rv.Type().Key().Kind() <= reflect.Int64
	sort.Slice(keys, func(i, j int) bool {
		if signed {
			return keys[i].Int() < keys[j].Int()
		}
		return keys[i].Uint() < keys[j].Uint()
	})
	buf = append(buf, '{')
	for i, k := range keys {
		if i > 0 {
			buf = append(buf, ',')
		}
		var key string
		if signed {
			key = strconv.FormatInt(k.Int(), 10)
		} else {
			key = strconv.FormatUint(k.Uint(), 10)
		}
		buf = AppendString(buf, key)
		buf = append(buf, ':')
		buf = AppendValue(buf, rv.MapIndex(k).Interface())
	}
	return append(buf, '}')
}

func appendFloat(buf []byte, f float64) []byte {
	switch {
	case math.IsNaN(f):
		return append(buf, "NaN"...)
	case math.IsInf(f, 1):
		return append(buf, "Infinity"...)
	case math.IsInf(f, -1):
		return append(buf, "-Infinity"...)
	}
	return append(buf, Float(f)...)
}

func appendNumber(buf []byte, n json.Number) []byte {
	if !strings.ContainsAny(n.String(), ".eE") {
		return append(buf, n.String()...)
	}
	f, err := n.Float64()
	if err != nil {
		return append(buf, n.String()...)
	}
	return appendFloat(buf, f)
}

func appendMarshaled(buf []byte, v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		return AppendString(buf, fmt.Sprint(v))
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return AppendString(buf, fmt.Sprint(v))
	}
	return AppendValue(buf, decoded)
}
