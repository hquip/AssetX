package core

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

type observedJSONReader struct {
	*strings.Reader
	maximum int
}

func (r *observedJSONReader) Read(p []byte) (int, error) {
	if len(p) > r.maximum {
		r.maximum = len(p)
	}
	return r.Reader.Read(p)
}

func TestSavedPayloadDecoderBoundsArrayBufferAndValidatesChecksum(t *testing.T) {
	type item struct {
		Value string `json:"value"`
	}
	type data struct {
		Items []item `json:"items"`
	}
	source := data{}
	for i := 0; i < 30000; i++ {
		source.Items = append(source.Items, item{Value: strings.Repeat("v", 100)})
	}
	payload, _ := json.Marshal(map[string]any{"items": source.Items, "ignored_graph": map[string]any{"nested": source.Items}})
	reader := &observedJSONReader{Reader: strings.NewReader(string(payload))}
	decoder := json.NewDecoder(reader)
	var decoded data
	if err := decodeSavedJSONFields(decoder, reflect.ValueOf(&decoded).Elem()); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Items) != 30000 || reader.maximum > 65536 {
		t.Fatalf("unbounded decoder buffer: items=%d read=%d", len(decoded.Items), reader.maximum)
	}
	project := createJSStorageProject(t)
	run := createJSRun(t, project.ID, "streaming result", "running")
	if err := SaveProjectJSRunPayload(project.ID, run.ID, payload); err != nil {
		t.Fatal(err)
	}
	decoded = data{}
	checksum, err := DecodeProjectJSRunPayload(project.ID, run.ID, &decoded)
	if err != nil || checksum == "" || len(decoded.Items) != 30000 {
		t.Fatalf("streaming roundtrip failed: %v", err)
	}
	db, err := openDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`UPDATE project_js_run_payloads SET checksum='invalid' WHERE run_id=?`, run.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = DecodeProjectJSRunPayload(project.ID, run.ID, &decoded); err == nil {
		t.Fatal("corrupt checksum accepted")
	}
}
