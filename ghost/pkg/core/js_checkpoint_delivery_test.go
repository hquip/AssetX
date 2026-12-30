package core

import (
	"encoding/json"
	"testing"
)

func TestCheckpointDeliveryAtomicCursorAndLateLexicalURL(t *testing.T) {
	p := createJSStorageProject(t)
	r := createJSRun(t, p.ID, "delivery", "running")
	save := func(u string) {
		t.Helper()
		if err := SaveProjectJSPageCheckpoint(p.ID, r.ID, u, []byte(`{"page":{"url":"`+u+`","status":200}}`)); err != nil {
			t.Fatal(err)
		}
	}
	save("https://example.test/z.js")
	batch, err := NextJSCheckpointDeliveryBatch(p.ID, r.ID)
	if err != nil || len(batch.Pages) != 1 {
		t.Fatalf("first %+v %v", batch, err)
	}
	if _, err = QueueJSCheckpointDelivery(p.ID, r.ID, batch, json.RawMessage(`invalid`), "a"); err == nil {
		t.Fatal("invalid payload accepted")
	}
	again, _ := NextJSCheckpointDeliveryBatch(p.ID, r.ID)
	if again.After != 0 || len(again.Pages) != 1 {
		t.Fatal("failed enqueue advanced cursor")
	}
	item, err := QueueJSCheckpointDelivery(p.ID, r.ID, batch, json.RawMessage(`{"sealed":"fixture"}`), "a")
	if err != nil || item.ID == 0 {
		t.Fatal(err)
	}
	if _, err = QueueJSCheckpointDelivery(p.ID, r.ID, batch, json.RawMessage(`{"sealed":"fixture"}`), "a"); err == nil {
		t.Fatal("stale producer accepted")
	}
	save("https://example.test/a.js")
	last, err := NextJSCheckpointDeliveryBatch(p.ID, r.ID)
	if err != nil || len(last.Pages) != 1 || last.Pages[0].PageURL != "https://example.test/a.js" {
		t.Fatalf("late URL missed %+v %v", last, err)
	}
	other := createJSRun(t, p.ID, "other", "running")
	saveOther := []byte(`{"page":{"url":"https://example.test/other.js","status":200}}`)
	if err = SaveProjectJSPageCheckpoint(p.ID, other.ID, "https://example.test/other.js", saveOther); err != nil {
		t.Fatal(err)
	}
	next, _ := NextJSCheckpointDeliveryBatch(p.ID, r.ID)
	if len(next.Pages) != 1 {
		t.Fatal("cross-run checkpoint leak")
	}
}

func TestResourceCompletionRetainsOriginalCheckpointNavigation(t *testing.T) {
	p := createJSStorageProject(t)
	r := createJSRun(t, p.ID, "resource retention", "running")
	r.Config = `{"follow_document_links":false}`
	var err error
	r, err = SaveProjectJSRun(r)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(`{"page":{"url":"https://example.test/","status":200,"references":["https://example.test/article/1.html"]}}`)
	if err = SaveProjectJSPageCheckpoint(p.ID, r.ID, "https://example.test/", data); err != nil {
		t.Fatal(err)
	}
	if _, err = CompleteProjectJSRun(p.ID, r.ID, "done", "", []byte(`{"pages":[]}`), ProjectJSStructuredResult{}); err != nil {
		t.Fatal(err)
	}
	cp, err := LoadProjectJSPageCheckpoint(p.ID, r.ID, "https://example.test/")
	if err != nil || string(cp.Checkpoint) != string(data) {
		t.Fatalf("original navigation removed: %v", err)
	}
}
