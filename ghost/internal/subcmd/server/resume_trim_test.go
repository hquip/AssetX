package server

import (
	"testing"

	"github.com/hquip/agent_ai/pkg/core"
)

func srcState(status string) core.CheckpointSourceState {
	return core.CheckpointSourceState{Status: status, Count: 1}
}

// TestTrimResumedRequestSkipsDoneTargets 是这次修 bug 的主断言：多目标批量被中断后
// 必须从「没跑完的那些目标」接着跑，而不是从第 1 个重头来。
func TestTrimResumedRequestSkipsDoneTargets(t *testing.T) {
	saved := searchReq{
		ProjectID: 7,
		Targets:   []string{"a.com", "b.com", "c.com", "d.com"},
		Sources:   []string{"quake", "fofa", "hunter"},
	}
	cp := core.TaskCheckpoint{
		DoneTargets: []string{"a.com", "c.com"},
		// 多目标时 source_states 只剩最后一个目标的状态，绝不能拿它裁源。
		SourceStates: map[string]core.CheckpointSourceState{
			"quake":  srcState("success"),
			"fofa":   srcState("success"),
			"hunter": srcState("success"),
		},
	}
	got, trim := trimResumedRequest(saved, cp)
	if trim.SavedTargets != 4 || trim.DoneTargets != 2 || trim.Remaining != 2 {
		t.Fatalf("账目不对: %+v", trim)
	}
	remaining := normalizeRunTargets(&got)
	if len(remaining) != 2 || remaining[0] != "b.com" || remaining[1] != "d.com" {
		t.Fatalf("剩余目标 = %v, want [b.com d.com]", remaining)
	}
	// 关键回归：多目标下源列表必须原样保留。裁空会让 buildRunnerConfig 回落成
	// 「配置里的全部启用源」，等于拿用户没勾的源去打对方站点。
	if len(got.Sources) != 3 {
		t.Fatalf("多目标续跑把源裁成了 %v，应保持原样", got.Sources)
	}
}

// TestTrimResumedRequestSingleTargetStillTrimsSources 确认单目标那条路没被改坏：
// 那里的 source_states 没有被覆盖问题，按源续跑仍然是对的、也是有价值的。
func TestTrimResumedRequestSingleTargetStillTrimsSources(t *testing.T) {
	saved := searchReq{
		Target:  "a.com",
		Sources: []string{"quake", "fofa", "hunter", "zoomeye"},
	}
	cp := core.TaskCheckpoint{
		SourceStates: map[string]core.CheckpointSourceState{
			"quake":   srcState("success"),
			"fofa":    srcState("cache_hit"),
			"hunter":  srcState("error"), // 失败的要重跑
			"zoomeye": srcState("running"),
		},
	}
	got, trim := trimResumedRequest(saved, cp)
	if trim.Remaining != 1 {
		t.Fatalf("单目标未完成时应还剩 1 个目标, got %+v", trim)
	}
	if len(got.Sources) != 2 || got.Sources[0] != "hunter" || got.Sources[1] != "zoomeye" {
		t.Fatalf("剩余源 = %v, want [hunter zoomeye]", got.Sources)
	}
}

// TestTrimResumedRequestAllTargetsDone 覆盖「跑完了但崩在保存 session 之前」：
// 没有任何活可干，必须报出来，不能默默重跑一遍。
func TestTrimResumedRequestAllTargetsDone(t *testing.T) {
	saved := searchReq{ProjectID: 7, Targets: []string{"a.com", "b.com"}, Sources: []string{"quake"}}
	cp := core.TaskCheckpoint{DoneTargets: []string{"a.com", "b.com"}}
	_, trim := trimResumedRequest(saved, cp)
	if trim.Remaining != 0 {
		t.Fatalf("目标全跑完时应无剩余, got %+v", trim)
	}
}

// TestTrimResumedRequestSingleTargetAllSourcesDone 覆盖「采集全干完、崩在后续链路上」：
// 目标要留着把后半程（存 session、历史 JS 抓取）跑完，但一个源都不该再请求。
// NoSourcesLeft 就是用来把这种「空」和「用户没指定源」区分开的——后者会被
// buildRunnerConfig 回落成「配置里的全部启用源」，等于拿用户没勾的源重打一遍。
func TestTrimResumedRequestSingleTargetAllSourcesDone(t *testing.T) {
	saved := searchReq{Target: "a.com", Sources: []string{"quake", "fofa"}}
	cp := core.TaskCheckpoint{
		SourceStates: map[string]core.CheckpointSourceState{
			"quake": srcState("success"),
			"fofa":  srcState("empty"),
		},
	}
	got, trim := trimResumedRequest(saved, cp)
	if trim.Remaining != 1 {
		t.Fatalf("目标要留着跑后续链路, got %+v", trim)
	}
	if len(got.Sources) != 0 {
		t.Fatalf("源应被裁空, got %v", got.Sources)
	}
	if !trim.NoSourcesLeft {
		t.Fatal("NoSourcesLeft 必须为 true，否则空源列表会回落成全部启用源")
	}
}

// TestTrimResumedRequestNoSourcesLeftOnlyWhenActuallyDone 划清 NoSourcesLeft 的边界：
// 只有「原本有源、全跑完了」才置位。误置位会让本该跑的源一个都不跑，整轮静默空转。
func TestTrimResumedRequestNoSourcesLeftOnlyWhenActuallyDone(t *testing.T) {
	cases := []struct {
		name  string
		saved searchReq
		cp    core.TaskCheckpoint
		want  bool
	}{
		{
			name:  "还有源没跑完",
			saved: searchReq{Target: "a.com", Sources: []string{"quake", "fofa"}},
			cp:    core.TaskCheckpoint{SourceStates: map[string]core.CheckpointSourceState{"quake": srcState("success")}},
		},
		{
			name:  "原本就没指定源",
			saved: searchReq{Target: "a.com"},
			cp:    core.TaskCheckpoint{SourceStates: map[string]core.CheckpointSourceState{"quake": srcState("success")}},
		},
		{
			name:  "多目标不按源裁剪",
			saved: searchReq{ProjectID: 7, Targets: []string{"a.com", "b.com"}, Sources: []string{"quake"}},
			cp:    core.TaskCheckpoint{SourceStates: map[string]core.CheckpointSourceState{"quake": srcState("success")}},
		},
		{
			name:  "单目标全跑完",
			saved: searchReq{Target: "a.com", Sources: []string{"quake"}},
			cp:    core.TaskCheckpoint{SourceStates: map[string]core.CheckpointSourceState{"quake": srcState("success")}},
			want:  true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, trim := trimResumedRequest(c.saved, c.cp); trim.NoSourcesLeft != c.want {
				t.Fatalf("NoSourcesLeft = %v, want %v", trim.NoSourcesLeft, c.want)
			}
		})
	}
}

// TestTrimResumedRequestCommaSeparatedTarget 覆盖非项目请求：Target 单字段里可以塞
// 逗号分隔的多目标。按整串比对 done_targets 永远命不中，已跑完的会被重跑。
func TestTrimResumedRequestCommaSeparatedTarget(t *testing.T) {
	saved := searchReq{Target: "a.com,b.com,c.com", Sources: []string{"quake"}}
	cp := core.TaskCheckpoint{DoneTargets: []string{"a.com", "b.com"}}
	got, trim := trimResumedRequest(saved, cp)
	if trim.SavedTargets != 3 || trim.DoneTargets != 2 || trim.Remaining != 1 {
		t.Fatalf("账目不对: %+v", trim)
	}
	remaining := normalizeRunTargets(&got)
	if len(remaining) != 1 || remaining[0] != "c.com" {
		t.Fatalf("剩余目标 = %v, want [c.com]", remaining)
	}
}

// TestTrimResumedRequestNoCheckpointProgress 是升级前就在跑的老 checkpoint：
// done_targets 迁移成 '[]'，推断不出跑到哪了，只能整轮重来。这里锁定「重来」是
// 完整的一轮——不能又不跳目标、又把源裁没了（那正是修之前的行为）。
func TestTrimResumedRequestNoCheckpointProgress(t *testing.T) {
	saved := searchReq{
		ProjectID: 7,
		Targets:   []string{"a.com", "b.com", "c.com"},
		Sources:   []string{"quake", "fofa"},
	}
	cp := core.TaskCheckpoint{
		SourceStates: map[string]core.CheckpointSourceState{
			"quake": srcState("success"),
			"fofa":  srcState("success"),
		},
	}
	got, trim := trimResumedRequest(saved, cp)
	if trim.Remaining != 3 {
		t.Fatalf("无进度记录时应重跑全部 3 个目标, got %+v", trim)
	}
	if len(got.Sources) != 2 {
		t.Fatalf("源被裁成了 %v，多目标下不该按 source_states 裁", got.Sources)
	}
}

// TestTrimResumedRequestPreservesRequestFields 防的是裁剪顺手改坏别的字段——
// 续跑必须沿用原请求的项目、并发、严格模式等设置，否则第二段跑出来的口径和第一段不一致。
func TestTrimResumedRequestPreservesRequestFields(t *testing.T) {
	saved := searchReq{
		ProjectID:         7,
		Targets:           []string{"a.com", "b.com"},
		Sources:           []string{"quake"},
		Concurrency:       30,
		TargetConcurrency: 4,
		SrcTimeout:        20,
	}
	cp := core.TaskCheckpoint{DoneTargets: []string{"a.com"}}
	got, _ := trimResumedRequest(saved, cp)
	if got.ProjectID != 7 || got.Concurrency != 30 || got.TargetConcurrency != 4 || got.SrcTimeout != 20 {
		t.Fatalf("续跑请求丢了原设置: %+v", got)
	}
}
