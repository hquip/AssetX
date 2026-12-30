package core

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
)

// Decode directly from the compressed payload. A large saved crawl must not
// allocate its entire uncompressed JSON several times before decoding it.
// Length, checksum, gzip integrity and the single-JSON-value rule still apply.
func DecodeProjectJSRunPayload(projectID, runID int, destination any) (string, error) {
	db, err := openDB()
	if err != nil {
		return "", err
	}
	defer db.Close()
	if err = ensureProjectJSRun(db, projectID, runID); err != nil {
		return "", err
	}
	var codec, checksum string
	var compressed []byte
	var originalSize int
	err = db.QueryRow(`SELECT codec,payload,original_size,checksum FROM project_js_run_payloads WHERE run_id=?`, runID).Scan(&codec, &compressed, &originalSize, &checksum)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
		var inline string
		if err = db.QueryRow(`SELECT result FROM project_js_runs WHERE id=? AND project_id=?`, runID, projectID).Scan(&inline); err != nil {
			return "", err
		}
		if err = json.Unmarshal([]byte(inline), destination); err != nil {
			return "", err
		}
		hash := sha256.Sum256([]byte(inline))
		return hex.EncodeToString(hash[:]), nil
	}
	if codec != "gzip-json" || originalSize < 0 || uint64(originalSize) >= uint64(^uint(0)>>1) {
		return "", fmt.Errorf("invalid saved JavaScript payload metadata")
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return "", err
	}
	defer reader.Close()
	limit := &io.LimitedReader{R: reader, N: int64(originalSize) + 1}
	hash := sha256.New()
	decoder := json.NewDecoder(io.TeeReader(limit, hash))
	value := reflect.ValueOf(destination)
	if value.Kind() != reflect.Pointer || value.IsNil() {
		return "", fmt.Errorf("payload destination must be a non-nil pointer")
	}
	if err = decodeSavedJSONFields(decoder, value.Elem()); err != nil {
		return "", err
	}
	var trailing any
	if err = decoder.Decode(&trailing); err != io.EOF {
		return "", fmt.Errorf("saved JavaScript payload contains trailing data: %v", err)
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if limit.N != 1 || checksum != "" && checksum != actual {
		return "", fmt.Errorf("saved JavaScript payload length or checksum mismatch")
	}
	return actual, nil
}

// json.Decoder.Decode buffers a complete JSON value. Decode each top-level
// slice element separately, including slices inside relation objects, so a
// multi-gigabyte result does not become a multi-gigabyte decoder buffer.
func decodeSavedJSONFields(decoder *json.Decoder, value reflect.Value) error {
	typ := value.Type()
	if value.Kind() == reflect.Pointer && typ.Elem().Kind() == reflect.Struct {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		if token == nil {
			value.SetZero()
			return nil
		}
		if token != json.Delim('{') {
			return fmt.Errorf("expected JSON object")
		}
		if value.IsNil() {
			value.Set(reflect.New(typ.Elem()))
		}
		return decodeSavedJSONObject(decoder, value.Elem())
	}
	if value.Kind() == reflect.Struct {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		if token == nil {
			return nil
		}
		if token != json.Delim('{') {
			return fmt.Errorf("expected JSON object")
		}
		return decodeSavedJSONObject(decoder, value)
	}
	if value.Kind() == reflect.Slice && typ.Elem().Kind() != reflect.Uint8 {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		if token == nil {
			value.SetZero()
			return nil
		}
		if token != json.Delim('[') {
			return fmt.Errorf("expected JSON array")
		}
		value.Set(reflect.MakeSlice(typ, 0, 0))
		for decoder.More() {
			element := reflect.New(typ.Elem())
			if err = decoder.Decode(element.Interface()); err != nil {
				return err
			}
			value.Set(reflect.Append(value, element.Elem()))
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return fmt.Errorf("expected JSON array end")
		}
		return nil
	}
	return decoder.Decode(value.Addr().Interface())
}

func decodeSavedJSONObject(decoder *json.Decoder, value reflect.Value) error {
	fields := map[string]int{}
	typ := value.Type()
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		if field.PkgPath != "" {
			continue
		}
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = field.Name
		}
		fields[name] = i
	}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return err
		}
		name, ok := key.(string)
		if !ok {
			return fmt.Errorf("expected JSON field name")
		}
		if index, exists := fields[name]; exists {
			if err = decodeSavedJSONFields(decoder, value.Field(index)); err != nil {
				return err
			}
		} else {
			if err = skipSavedJSONValue(decoder); err != nil {
				return err
			}
		}
	}
	end, err := decoder.Token()
	if err != nil {
		return err
	}
	if end != json.Delim('}') {
		return fmt.Errorf("expected JSON object end")
	}
	return nil
}

func skipSavedJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	if delim == '{' {
		for decoder.More() {
			if _, err = decoder.Token(); err != nil {
				return err
			}
			if err = skipSavedJSONValue(decoder); err != nil {
				return err
			}
		}
	} else if delim == '[' {
		for decoder.More() {
			if err = skipSavedJSONValue(decoder); err != nil {
				return err
			}
		}
	} else {
		return fmt.Errorf("unexpected JSON delimiter")
	}
	_, err = decoder.Token()
	return err
}
