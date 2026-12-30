package server

import "testing"

func TestSessionDisplayNameUsesProjectName(t *testing.T) {
	if got := sessionDisplayName("蚂蚁集团 SRC", "antgroup-inc.cn (+315)", "done"); got != "蚂蚁集团 SRC" {
		t.Fatalf("project task name = %q, want project name", got)
	}
}

func TestSessionDisplayNameKeepsManualTargetName(t *testing.T) {
	if got := sessionDisplayName("", "example.com", "done"); got != "example.com" {
		t.Fatalf("manual task name = %q, want target", got)
	}
}

func TestSessionDisplayNameMarksProjectErrors(t *testing.T) {
	if got := sessionDisplayName("蚂蚁集团 SRC", "antgroup-inc.cn", "error"); got != "蚂蚁集团 SRC [error]" {
		t.Fatalf("failed project task name = %q", got)
	}
}
