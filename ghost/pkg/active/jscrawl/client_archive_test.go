package jscrawl

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"testing"
)

func TestAPKArchiveFindsConfigAndDexURLsWithoutExtractingFiles(t *testing.T) {
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	entry, _ := archive.Create("assets/config.js")
	_, _ = entry.Write([]byte(`const config={baseURL:'https://api.example.test/v1',dev:'https://dev.example.test/'};`))
	value := []byte("https://dex.example.test/v2")
	dex := make([]byte, 68)
	copy(dex, []byte("dex\n035\x00"))
	binary.LittleEndian.PutUint32(dex[56:60], 1)
	binary.LittleEndian.PutUint32(dex[60:64], 64)
	binary.LittleEndian.PutUint32(dex[64:68], 68)
	dex = append(dex, byte(len(value)))
	dex = append(dex, value...)
	dex = append(dex, 0)
	entry, _ = archive.Create("classes.dex")
	_, _ = entry.Write(dex)
	entry, _ = archive.Create("../../outside.js")
	_, _ = entry.Write([]byte(`const apiBase='https://bad.invalid/';`))
	_ = archive.Close()
	result, err := AnalyzeClientArchive("fixture.apk", buffer.Bytes(), "https://example.test/", Config{DiscoveryRoots: []string{"example.test"}})
	if err != nil || result.ClientArtifact.ParsedEntries != 2 || result.ClientArtifact.SkippedEntries != 1 {
		t.Fatalf("APK parse: %+v %v", result, err)
	}
	urls := map[string]bool{}
	for _, item := range result.Discoveries {
		urls[item.URL] = true
		if !item.InScope {
			t.Errorf("scope not attached: %+v", item)
		}
	}
	for _, expected := range []string{"https://api.example.test/v1", "https://dev.example.test/", "https://dex.example.test/v2"} {
		if !urls[expected] {
			t.Errorf("package URL missing: %s (%v)", expected, urls)
		}
	}
}

func TestUnencryptedWxapkgIndexAndInvalidBounds(t *testing.T) {
	name := []byte("app.js")
	body := []byte(`const apiBase='https://app.example.test/';`)
	data := make([]byte, 18+4+len(name)+8)
	data[0] = 0xbe
	data[13] = 0xed
	binary.BigEndian.PutUint32(data[14:18], 1)
	binary.BigEndian.PutUint32(data[18:22], uint32(len(name)))
	copy(data[22:], name)
	position := 22 + len(name)
	binary.BigEndian.PutUint32(data[position:position+4], uint32(len(data)))
	binary.BigEndian.PutUint32(data[position+4:position+8], uint32(len(body)))
	data = append(data, body...)
	result, err := AnalyzeClientArchive("fixture.wxapkg", data, "https://example.test/", Config{DiscoveryRoots: []string{"example.test"}})
	if err != nil || len(result.Discoveries) == 0 {
		t.Fatalf("wxapkg parse: %+v %v", result, err)
	}
	binary.BigEndian.PutUint32(data[position:position+4], uint32(len(data)+1))
	if _, err = AnalyzeClientArchive("broken.wxapkg", data, "https://example.test/", Config{}); err == nil {
		t.Fatal("invalid package bounds accepted")
	}
}
