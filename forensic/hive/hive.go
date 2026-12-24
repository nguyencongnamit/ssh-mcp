// Package hive reads keys and values from an offline Windows registry hive
// (SYSTEM, SOFTWARE, NTUSER.DAT, Amcache.hve) and emits JSON lines.
//
// Hives come from a possibly compromised host and are hostile input: every
// walk runs under recover(), depth and row counts are capped, and binary
// values are truncated.
package hive

import (
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"

	"www.velocidex.com/golang/regparser"
)

// Row is one value (or one key with no values) written as a JSON line.
type Row struct {
	Key       string   `json:"key"`
	LastWrite string   `json:"last_write,omitempty"`
	Name      string   `json:"name,omitempty"`
	Type      string   `json:"type,omitempty"`
	Data      string   `json:"data,omitempty"`
	Multi     []string `json:"multi,omitempty"`
	Hive      string   `json:"hive,omitempty"`
}

// Options bound a walk.
type Options struct {
	Depth     int // 0 = only the key itself
	MaxRows   int // 0 = 10000
	MaxBinary int // bytes of REG_BINARY shown as hex; 0 = 256
}

// ErrNotFound means the key path does not exist in the hive.
var ErrNotFound = fmt.Errorf("key not found")

// ErrLimit means MaxRows was reached.
var ErrLimit = fmt.Errorf("row limit reached")

// Walk emits rows for keyPath and, to opt.Depth levels, its subkeys.
func Walk(r io.ReaderAt, name, keyPath string, opt Options, emit func(Row) error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("malformed hive: %v", p)
		}
	}()
	if opt.MaxRows <= 0 {
		opt.MaxRows = 10000
	}
	if opt.MaxBinary <= 0 {
		opt.MaxBinary = 256
	}
	reg, err := regparser.NewRegistry(r)
	if err != nil {
		return err
	}
	key := reg.OpenKey(keyPath)
	if key == nil {
		return ErrNotFound
	}
	n := 0
	var walk func(k *regparser.CM_KEY_NODE, path string, depth int) error
	walk = func(k *regparser.CM_KEY_NODE, path string, depth int) error {
		lw := ""
		if t := k.LastWriteTime(); t != nil && !t.IsZero() {
			lw = t.UTC().Format(time.RFC3339)
		}
		vals := k.Values()
		if len(vals) == 0 {
			n++
			if n > opt.MaxRows {
				return ErrLimit
			}
			if err := emit(Row{Key: path, LastWrite: lw, Hive: name}); err != nil {
				return err
			}
		}
		for _, v := range vals {
			n++
			if n > opt.MaxRows {
				return ErrLimit
			}
			row := Row{Key: path, LastWrite: lw, Name: v.ValueName(), Type: v.TypeString(), Hive: name}
			fill(&row, v.ValueData(), opt.MaxBinary)
			if err := emit(row); err != nil {
				return err
			}
		}
		if depth >= opt.Depth {
			return nil
		}
		for _, sk := range k.Subkeys() {
			if err := walk(sk, path+`\`+sk.Name(), depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(key, normPath(keyPath), 0)
}

func normPath(p string) string {
	p = strings.ReplaceAll(p, "/", `\`)
	return strings.Trim(p, `\`)
}

func fill(row *Row, vd *regparser.ValueData, maxBin int) {
	if vd == nil {
		return
	}
	switch vd.Type {
	case regparser.REG_SZ, regparser.REG_EXPAND_SZ, regparser.REG_LINK:
		row.Data = strings.TrimRight(vd.String, "\x00")
	case regparser.REG_MULTI_SZ:
		row.Multi = vd.MultiSz
	case regparser.REG_DWORD, regparser.REG_DWORD_BIG_ENDIAN, regparser.REG_QWORD:
		row.Data = fmt.Sprint(vd.Uint64)
	default:
		b := vd.Data
		suffix := ""
		if len(b) > maxBin {
			b, suffix = b[:maxBin], fmt.Sprintf("...(%d bytes)", len(vd.Data))
		}
		row.Data = hex.EncodeToString(b) + suffix
	}
}
