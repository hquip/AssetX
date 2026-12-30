package jscrawl

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net/url"
	"path"
	"strings"
	"unicode/utf16"
)

type ClientArtifact struct {
	Filename       string `json:"filename"`
	Format         string `json:"format"`
	SHA256         string `json:"sha256"`
	Bytes          int    `json:"bytes"`
	Entries        int    `json:"entries"`
	ParsedEntries  int    `json:"parsed_entries"`
	SkippedEntries int    `json:"skipped_entries"`
}
type clientFile struct {
	name string
	body []byte
}

// AnalyzeClientArchive reads in memory; it never extracts files to the host.
// DEX and Android binary XML/resource pools are scanned as strings, not executed.
func AnalyzeClientArchive(filename string, data []byte, base string, cfg Config) (*Result, error) {
	cfg.Normalize()
	cfg.Seeds = []string{base}
	artifact := &ClientArtifact{Filename: path.Base(strings.ReplaceAll(filename, "\\", "/")), Bytes: len(data), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	var files []clientFile
	if bytes.HasPrefix(data, []byte{'P', 'K'}) {
		artifact.Format = "zip"
		if strings.HasSuffix(strings.ToLower(filename), ".apk") {
			artifact.Format = "apk"
		}
		reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, fmt.Errorf("invalid ZIP/APK package")
		}
		var expanded int64
		for _, entry := range reader.File {
			artifact.Entries++
			name := strings.ReplaceAll(entry.Name, "\\", "/")
			if entry.FileInfo().IsDir() || strings.HasPrefix(name, "/") || strings.HasPrefix(path.Clean(name), "../") {
				artifact.SkippedEntries++
				continue
			}
			if !clientFileSupported(name) {
				artifact.SkippedEntries++
				continue
			}
			if entry.UncompressedSize64 > 32<<20 || expanded+int64(entry.UncompressedSize64) > 128<<20 {
				return nil, fmt.Errorf("package expanded content exceeds processing budget")
			}
			opened, err := entry.Open()
			if err != nil {
				return nil, fmt.Errorf("package entry could not be read")
			}
			body, err := io.ReadAll(io.LimitReader(opened, 32<<20+1))
			_ = opened.Close()
			if err != nil || len(body) > 32<<20 {
				return nil, fmt.Errorf("package entry could not be processed")
			}
			expanded += int64(len(body))
			files = append(files, clientFile{name: name, body: body})
		}
	} else if len(data) >= 18 && data[0] == 0xbe && data[13] == 0xed {
		artifact.Format = "wxapkg"
		count := int(binary.BigEndian.Uint32(data[14:18]))
		offset := 18
		if count > len(data)/12 {
			return nil, fmt.Errorf("invalid wxapkg index")
		}
		for index := 0; index < count; index++ {
			artifact.Entries++
			if offset+4 > len(data) {
				return nil, fmt.Errorf("truncated wxapkg index")
			}
			length := int(binary.BigEndian.Uint32(data[offset : offset+4]))
			offset += 4
			if length < 0 || offset+length+8 > len(data) {
				return nil, fmt.Errorf("invalid wxapkg filename")
			}
			name := string(data[offset : offset+length])
			offset += length
			start, size := int(binary.BigEndian.Uint32(data[offset:offset+4])), int(binary.BigEndian.Uint32(data[offset+4:offset+8]))
			offset += 8
			if start < 0 || size < 0 || start > len(data) || size > len(data)-start {
				return nil, fmt.Errorf("invalid wxapkg entry bounds")
			}
			if !clientFileSupported(name) {
				artifact.SkippedEntries++
				continue
			}
			files = append(files, clientFile{name: name, body: data[start : start+size]})
		}
	} else {
		return nil, fmt.Errorf("unsupported or encrypted package; upload APK/ZIP or an unencrypted wxapkg")
	}
	result := &Result{Seeds: []string{base}, ClientArtifact: artifact}
	crawler := newCrawler(&cfg)
	for _, file := range files {
		text := string(file.body)
		if strings.HasSuffix(strings.ToLower(file.name), ".dex") {
			text = strings.Join(dexStrings(file.body), "\n")
		}
		if strings.HasSuffix(strings.ToLower(file.name), ".arsc") || (strings.HasSuffix(strings.ToLower(file.name), ".xml") && len(file.body) > 0 && file.body[0] != byte('<')) {
			text = strings.Join(androidStringPools(file.body), "\n")
		}
		if text == "" {
			artifact.SkippedEntries++
			continue
		}
		artifact.ParsedEntries++
		source := "client://" + artifact.SHA256 + "/" + url.PathEscape(file.name)
		page := &Page{URL: source, Source: "client-artifact", BodyLen: len(file.body), BodySHA256: fmt.Sprintf("%x", sha256.Sum256(file.body))}
		page.Matches = scanBody(text)
		astMatches, discoveries := extractJavaScriptIntelligence(base, text, true, true)
		for _, match := range astMatches {
			page.Matches = appendUniqueMatch(page.Matches, match)
		}
		for _, match := range page.Matches {
			if match.Type == "endpoint" && (strings.HasPrefix(match.Value, "http://") || strings.HasPrefix(match.Value, "https://")) {
				item := newDiscovery(base, match.Value, "client_endpoint", "", file.name, "medium")
				if item != nil {
					parsed, _ := url.Parse(item.FollowURL)
					parsed.Path = "/"
					parsed.RawPath = ""
					item.FollowURL = parsed.String()
					discoveries = appendDiscovery(discoveries, item)
				}
			}
		}
		for _, item := range discoveries {
			item.Source = source
			page.Discoveries = appendDiscovery(page.Discoveries, item)
		}
		crawler.classifyDiscoveries(page.Discoveries)
		if len(page.Matches) > 0 || len(page.Discoveries) > 0 {
			result.Pages = append(result.Pages, page)
		}
	}
	result.Endpoints, result.Secrets, result.Stats = aggregate(result.Pages, nil)
	finalizeIntelligence(result)
	return result, nil
}

func clientFileSupported(name string) bool {
	for _, extension := range []string{".js", ".mjs", ".json", ".xml", ".yaml", ".yml", ".properties", ".txt", ".dex", ".arsc", ".html", ".ini", ".env"} {
		if strings.HasSuffix(strings.ToLower(name), extension) {
			return true
		}
	}
	return strings.HasSuffix(strings.ToLower(name), "/env") || strings.EqualFold(path.Base(name), "env")
}

func dexStrings(data []byte) []string {
	if len(data) < 64 || !bytes.HasPrefix(data, []byte("dex\n")) {
		return nil
	}
	count, offset := uint64(binary.LittleEndian.Uint32(data[56:60])), uint64(binary.LittleEndian.Uint32(data[60:64]))
	if offset > uint64(len(data)) || count > (uint64(len(data))-offset)/4 {
		return nil
	}
	var stringsOut []string
	for index := uint64(0); index < count; index++ {
		start := int(binary.LittleEndian.Uint32(data[offset+index*4 : offset+index*4+4]))
		if start >= len(data) {
			continue
		}
		for step := 0; step < 5 && start < len(data); step++ {
			value := data[start]
			start++
			if value&0x80 == 0 {
				break
			}
		}
		if start >= len(data) {
			continue
		}
		end := bytes.IndexByte(data[start:], 0)
		if end < 0 {
			continue
		}
		stringsOut = append(stringsOut, string(data[start:start+end]))
	}
	return stringsOut
}

func androidStringPools(data []byte) []string {
	var output []string
	for offset := 0; offset+28 <= len(data); offset += 2 {
		if binary.LittleEndian.Uint16(data[offset:offset+2]) != 1 {
			continue
		}
		header, size := int(binary.LittleEndian.Uint16(data[offset+2:offset+4])), int(binary.LittleEndian.Uint32(data[offset+4:offset+8]))
		if header < 28 || size < header || size > len(data)-offset {
			continue
		}
		count := int(binary.LittleEndian.Uint32(data[offset+8 : offset+12]))
		flags := binary.LittleEndian.Uint32(data[offset+16 : offset+20])
		start := int(binary.LittleEndian.Uint32(data[offset+20 : offset+24]))
		if count < 0 || count > (size-header)/4 || start < header || start >= size {
			continue
		}
		for index := 0; index < count; index++ {
			position := offset + start + int(binary.LittleEndian.Uint32(data[offset+header+index*4:offset+header+index*4+4]))
			end := offset + size
			if position >= end {
				continue
			}
			if flags&0x100 != 0 {
				_, position = androidLength8(data, position, end)
				length, next := androidLength8(data, position, end)
				if length >= 0 && next+length <= end {
					output = append(output, string(data[next:next+length]))
				}
			} else {
				if position+2 > end {
					continue
				}
				length := int(binary.LittleEndian.Uint16(data[position : position+2]))
				position += 2
				if length&0x8000 != 0 {
					if position+2 > end {
						continue
					}
					length = ((length & 0x7fff) << 16) | int(binary.LittleEndian.Uint16(data[position:position+2]))
					position += 2
				}
				if length < 0 || length > (end-position)/2 {
					continue
				}
				units := make([]uint16, length)
				for n := range units {
					units[n] = binary.LittleEndian.Uint16(data[position+n*2 : position+n*2+2])
				}
				output = append(output, string(utf16.Decode(units)))
			}
		}
		offset += size - 2
	}
	return output
}

func androidLength8(data []byte, position, end int) (int, int) {
	if position >= end {
		return -1, end
	}
	length := int(data[position])
	position++
	if length&0x80 != 0 {
		if position >= end {
			return -1, end
		}
		length = ((length & 0x7f) << 8) | int(data[position])
		position++
	}
	return length, position
}
