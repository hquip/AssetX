package hae

import (
	"encoding/json"
	"os"
	"sort"
	"testing"
)

func TestCloudCredentialValueFixtures(t *testing.T) {
	data, err := os.ReadFile("testdata/cloud_credentials.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name  string   `json:"name"`
		Body  string   `json:"body"`
		Kinds []string `json:"kinds"`
	}
	if err = json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	engine := New()
	for _, item := range cases {
		t.Run(item.Name, func(t *testing.T) {
			matches := extractCloudCredentialMatches(item.Body, 0)
			kinds := []string{}
			for _, matched := range matches {
				kinds = append(kinds, matched.kind)
			}
			sort.Strings(kinds)
			sort.Strings(item.Kinds)
			if len(kinds) != len(item.Kinds) {
				t.Fatalf("credential kinds=%v want=%v", kinds, item.Kinds)
			}
			for index := range kinds {
				if kinds[index] != item.Kinds[index] {
					t.Fatalf("kind=%q want=%q", kinds[index], item.Kinds[index])
				}
			}
			cloud := 0
			for _, matched := range engine.Apply(Message{ResponseBody: item.Body}) {
				if matched.Name != "Cloud Key" {
					continue
				}
				cloud++
				if !matched.Protected || matched.MatchedValue != "[受保护的匹配值]" || matched.CredentialKind == "" || matched.RawValue() == matched.MatchedValue {
					t.Fatal("credential evidence or masking missing")
				}
			}
			if cloud != len(item.Kinds) {
				t.Fatalf("engine cloud matches=%d want=%d", cloud, len(item.Kinds))
			}
		})
	}
}
