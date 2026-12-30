package core

import (
	"os"
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
)

func newCheckpointTestDB(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	if err := InitDB(); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
}

// TestCompleteTaskCheckpointTargetRecordsProgress 是多目标断点续跑的核心：
// checkpoint 必须记得住「724 个目标里跑完了哪些」。以前只有 source_states，
// 而它的 key 只有 source 名，会被每个目标依次覆盖，根本表达不了这件事。
func TestCompleteTaskCheckpointTargetRecordsProgress(t *testing.T) {
	newCheckpointTestDB(t)
	if err := SaveTaskCheckpoint("batch-1", map[string]any{"targets": []string{"a.com", "b.com", "c.com"}}); err != nil {
		t.Fatalf("SaveTaskCheckpoint: %v", err)
	}
	assetA := (&models.Asset{}).WithDomain("x.a.com")
	assetB := (&models.Asset{}).WithDomain("x.b.com")
	if err := CompleteTaskCheckpointTarget("batch-1", "a.com", []*models.Asset{assetA}); err != nil {
		t.Fatalf("complete a.com: %v", err)
	}
	if err := CompleteTaskCheckpointTarget("batch-1", "b.com", []*models.Asset{assetB}); err != nil {
		t.Fatalf("complete b.com: %v", err)
	}
	cp, err := LoadTaskCheckpoint("batch-1")
	if err != nil {
		t.Fatalf("LoadTaskCheckpoint: %v", err)
	}
	if len(cp.DoneTargets) != 2 || cp.DoneTargets[0] != "a.com" || cp.DoneTargets[1] != "b.com" {
		t.Fatalf("DoneTargets = %v, want [a.com b.com]", cp.DoneTargets)
	}
	if len(cp.Assets) != 2 {
		t.Fatalf("Assets = %d 条, want 2", len(cp.Assets))
	}
}

// TestCompleteTaskCheckpointTargetIsIdempotent 防的是资产被记两遍：恢复后重跑的
// 目标可能与旧记录重合，重复提交必须既不重复登记也不重复追加资产。
func TestCompleteTaskCheckpointTargetIsIdempotent(t *testing.T) {
	newCheckpointTestDB(t)
	if err := SaveTaskCheckpoint("batch-2", map[string]any{"targets": []string{"a.com"}}); err != nil {
		t.Fatalf("SaveTaskCheckpoint: %v", err)
	}
	asset := (&models.Asset{}).WithDomain("x.a.com")
	for i := 0; i < 3; i++ {
		if err := CompleteTaskCheckpointTarget("batch-2", "a.com", []*models.Asset{asset}); err != nil {
			t.Fatalf("complete #%d: %v", i, err)
		}
	}
	cp, err := LoadTaskCheckpoint("batch-2")
	if err != nil {
		t.Fatalf("LoadTaskCheckpoint: %v", err)
	}
	if len(cp.DoneTargets) != 1 {
		t.Fatalf("重复提交后 DoneTargets = %v，应该只有一条", cp.DoneTargets)
	}
	if len(cp.Assets) != 1 {
		t.Fatalf("重复提交后 Assets = %d 条，资产被记了多遍", len(cp.Assets))
	}
}

// TestCompleteTaskCheckpointTargetNilAssetsOnlyRecordsName 覆盖单目标路径：
// 那条路上资产已经由 UpdateTaskCheckpointSource 逐源写过了，这里只能登记目标名，
// 再追加一次就会把同一批资产记两遍。
func TestCompleteTaskCheckpointTargetNilAssetsOnlyRecordsName(t *testing.T) {
	newCheckpointTestDB(t)
	if err := SaveTaskCheckpoint("batch-3", map[string]any{"target": "a.com"}); err != nil {
		t.Fatalf("SaveTaskCheckpoint: %v", err)
	}
	asset := (&models.Asset{}).WithDomain("x.a.com")
	if err := UpdateTaskCheckpointSource("batch-3", "quake", CheckpointSourceState{Status: "success", Count: 1}, []*models.Asset{asset}); err != nil {
		t.Fatalf("UpdateTaskCheckpointSource: %v", err)
	}
	if err := CompleteTaskCheckpointTarget("batch-3", "a.com", nil); err != nil {
		t.Fatalf("CompleteTaskCheckpointTarget: %v", err)
	}
	cp, err := LoadTaskCheckpoint("batch-3")
	if err != nil {
		t.Fatalf("LoadTaskCheckpoint: %v", err)
	}
	if len(cp.DoneTargets) != 1 || cp.DoneTargets[0] != "a.com" {
		t.Fatalf("DoneTargets = %v", cp.DoneTargets)
	}
	if len(cp.Assets) != 1 {
		t.Fatalf("Assets = %d 条，传 nil 时不该再追加一遍", len(cp.Assets))
	}
}

// TestUpdateTaskCheckpointSourceNilAssetsLeavesBlobAlone 锁定那条廉价路径：
// 多目标批量靠它避开 assets 大对象的读改写（O(n²) 的来源）。它必须仍然写进
// source_states，同时一个字节都不动 assets。
func TestUpdateTaskCheckpointSourceNilAssetsLeavesBlobAlone(t *testing.T) {
	newCheckpointTestDB(t)
	if err := SaveTaskCheckpoint("batch-4", map[string]any{"targets": []string{"a.com", "b.com"}}); err != nil {
		t.Fatalf("SaveTaskCheckpoint: %v", err)
	}
	existing := (&models.Asset{}).WithDomain("kept.example.com")
	if err := CompleteTaskCheckpointTarget("batch-4", "a.com", []*models.Asset{existing}); err != nil {
		t.Fatalf("seed assets: %v", err)
	}
	if err := UpdateTaskCheckpointSource("batch-4", "quake", CheckpointSourceState{Status: "success", Count: 7}, nil); err != nil {
		t.Fatalf("UpdateTaskCheckpointSource(nil): %v", err)
	}
	cp, err := LoadTaskCheckpoint("batch-4")
	if err != nil {
		t.Fatalf("LoadTaskCheckpoint: %v", err)
	}
	if cp.SourceStates["quake"].Status != "success" || cp.SourceStates["quake"].Count != 7 {
		t.Fatalf("source_states 没写进去: %+v", cp.SourceStates)
	}
	if len(cp.Assets) != 1 || cp.Assets[0].Domain != "kept.example.com" {
		t.Fatalf("assets 被动了: %+v", cp.Assets)
	}
	if len(cp.DoneTargets) != 1 || cp.DoneTargets[0] != "a.com" {
		t.Fatalf("done_targets 被动了: %v", cp.DoneTargets)
	}
}

// TestTaskCheckpointStatusLifecycle 锁定「启动恢复」这条链路上的状态流转。
//
// ListRunningTaskCheckpoints 捞的是 status IN ('running','interrupted')，恢复流程
// 会先把任务标成 interrupted 再重跑。所以有两条必须成立：
//   - 续跑真的开始后要能改回 running（否则整轮运行期间这一列都是假的）；
//   - 续跑失败后必须能标成终态并从待恢复列表里消失（否则每次进程启动都重捞一次，
//     无限循环）。
func TestTaskCheckpointStatusLifecycle(t *testing.T) {
	newCheckpointTestDB(t)
	if err := SaveTaskCheckpoint("lifecycle-1", map[string]any{"targets": []string{"a.com"}}); err != nil {
		t.Fatalf("SaveTaskCheckpoint: %v", err)
	}
	inList := func() bool {
		list, err := ListRunningTaskCheckpoints()
		if err != nil {
			t.Fatalf("ListRunningTaskCheckpoints: %v", err)
		}
		for _, cp := range list {
			if cp.ID == "lifecycle-1" {
				return true
			}
		}
		return false
	}
	if !inList() {
		t.Fatal("新建的 running 任务应在待恢复列表里")
	}
	if err := FinishTaskCheckpoint("lifecycle-1", "interrupted"); err != nil {
		t.Fatalf("mark interrupted: %v", err)
	}
	if !inList() {
		t.Fatal("interrupted 任务应在待恢复列表里")
	}
	// 续跑成功：状态回到 running，且 request 不能被动过。
	before, err := LoadTaskCheckpoint("lifecycle-1")
	if err != nil {
		t.Fatalf("LoadTaskCheckpoint: %v", err)
	}
	if err := MarkTaskCheckpointRunning("lifecycle-1"); err != nil {
		t.Fatalf("MarkTaskCheckpointRunning: %v", err)
	}
	after, err := LoadTaskCheckpoint("lifecycle-1")
	if err != nil {
		t.Fatalf("LoadTaskCheckpoint: %v", err)
	}
	if after.Status != "running" {
		t.Fatalf("状态 = %q, want running", after.Status)
	}
	if after.Request != before.Request {
		t.Fatalf("request 被覆盖了：%q → %q", before.Request, after.Request)
	}
	// 续跑失败：标成终态后必须离开待恢复列表，否则每次启动都会重捞。
	if err := FinishTaskCheckpoint("lifecycle-1", "done"); err != nil {
		t.Fatalf("finish: %v", err)
	}
	if inList() {
		t.Fatal("终态任务仍在待恢复列表里，会被无限重复恢复")
	}
}

// TestCompleteTaskCheckpointTargetIgnoresBlankTarget 防止空目标名污染 done_targets
// ——恢复时空字符串会把 saved.Target 误判成已完成。
func TestCompleteTaskCheckpointTargetIgnoresBlankTarget(t *testing.T) {
	newCheckpointTestDB(t)
	if err := SaveTaskCheckpoint("batch-5", map[string]any{"targets": []string{"a.com"}}); err != nil {
		t.Fatalf("SaveTaskCheckpoint: %v", err)
	}
	if err := CompleteTaskCheckpointTarget("batch-5", "   ", nil); err != nil {
		t.Fatalf("空目标应静默忽略，得到: %v", err)
	}
	cp, err := LoadTaskCheckpoint("batch-5")
	if err != nil {
		t.Fatalf("LoadTaskCheckpoint: %v", err)
	}
	if len(cp.DoneTargets) != 0 {
		t.Fatalf("空目标被写进了 done_targets: %v", cp.DoneTargets)
	}
}
