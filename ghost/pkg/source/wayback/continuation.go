package wayback

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
)

const continuationMarker = "wayback_continuation_batch"
const continuationPrefix = "wayback continuation required: "

type continuationState struct {
	Target    string    `json:"target"`
	Provider  string    `json:"provider"`
	Next      string    `json:"next"`
	Pending   string    `json:"pending"`
	Complete  bool      `json:"complete"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Propagate a pending archive-batch marker to a derived source's metadata.
func ContinuationMarker(assets []*models.Asset) string {
	for _, a := range assets {
		if a != nil && a.Raw[continuationMarker] != "" {
			return a.Raw[continuationMarker]
		}
	}
	return ""
}
func MarkContinuation(asset *models.Asset, path string) {
	if asset != nil && path != "" {
		asset.WithRaw(continuationMarker, path)
	}
}

type continuationBatch struct {
	Assets   []*models.Asset `json:"assets"`
	Next     string          `json:"next"`
	Complete bool            `json:"complete"`
}

var continuationMu sync.Mutex

func (w *Wayback) continuationPath(domain string) string {
	if w.continuationPages <= 0 {
		return ""
	}
	key := sha256.Sum256([]byte(w.endpoint + "\x00" + strings.ToLower(domain) + fmt.Sprintf("|%t|%t", w.highValueOnly, w.includeBusinessPaths)))
	dir := w.continuationDir
	if dir == "" {
		dir = filepath.Join("data", "wayback-continuations")
	}
	return filepath.Join(dir, fmt.Sprintf("%x.json", key))
}
func readContinuation(path string) (continuationState, error) {
	var state continuationState
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	err = json.Unmarshal(b, &state)
	return state, err
}
func writeContinuation(path string, state continuationState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	state.UpdatedAt = time.Now().UTC()
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".cursor-*.tmp")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	if _, err = file.Write(b); err != nil {
		file.Close()
		return err
	}
	if err = file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func loadPendingContinuation(path string, state continuationState) ([]*models.Asset, error) {
	file, err := os.Open(path + ".pending.gz")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	var batch continuationBatch
	if err = json.NewDecoder(reader).Decode(&batch); err != nil {
		return nil, err
	}
	if len(batch.Assets) > 0 {
		batch.Assets[0].WithRaw(continuationMarker, path)
	}
	if batch.Complete {
		return batch.Assets, nil
	}
	return batch.Assets, fmt.Errorf("%smore archived records remain; saved cursor ready", continuationPrefix)
}

func savePendingContinuation(path string, assets []*models.Asset, next string) ([]*models.Asset, error) {
	if len(assets) == 0 {
		return assets, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return assets, err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".batch-*.tmp")
	if err != nil {
		return assets, err
	}
	name := file.Name()
	defer os.Remove(name)
	writer, _ := gzip.NewWriterLevel(file, gzip.BestSpeed)
	err = json.NewEncoder(writer).Encode(continuationBatch{Assets: assets, Next: next, Complete: next == ""})
	closeErr := writer.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = file.Sync()
	}
	file.Close()
	if err != nil {
		return assets, err
	}
	if err = os.Rename(name, path+".pending.gz"); err != nil {
		return assets, err
	}
	state, err := readContinuation(path)
	if err != nil {
		return assets, err
	}
	state.Pending = path + ".pending.gz"
	state.Complete = false
	if err = writeContinuation(path, state); err != nil {
		return assets, err
	}
	assets[0].WithRaw(continuationMarker, path)
	if next != "" {
		return assets, fmt.Errorf("%smore archived records remain; saved cursor ready", continuationPrefix)
	}
	return assets, nil
}

// Advance only after Ghost has durably stored the returned observations.
// Until then Search replays the same saved batch instead of skipping data.
func CommitContinuationAssets(assets []*models.Asset) error {
	continuationMu.Lock()
	defer continuationMu.Unlock()
	seen := map[string]bool{}
	for _, asset := range assets {
		if asset == nil {
			continue
		}
		path := asset.Raw[continuationMarker]
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		clean := filepath.Clean(path)
		base := filepath.Base(clean)
		if !strings.HasSuffix(base, ".json") || len(base) != 69 {
			return fmt.Errorf("invalid Wayback continuation marker")
		}
		state, err := readContinuation(clean)
		if err != nil {
			return err
		}
		delete(asset.Raw, continuationMarker)
		if state.Pending == "" {
			continue
		}
		file, err := os.Open(clean + ".pending.gz")
		if err != nil {
			return err
		}
		reader, err := gzip.NewReader(file)
		if err != nil {
			file.Close()
			return err
		}
		var batch continuationBatch
		err = json.NewDecoder(reader).Decode(&batch)
		reader.Close()
		file.Close()
		if err != nil {
			return err
		}
		state.Next = batch.Next
		state.Complete = batch.Complete
		state.Pending = ""
		if err = writeContinuation(clean, state); err != nil {
			return err
		}
		if err = os.Remove(clean + ".pending.gz"); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
