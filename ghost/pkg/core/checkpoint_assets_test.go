package core

import (
	"encoding/json"
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
)

// domainsOf 把资产列表压成域名切片，方便断言顺序和条数。
func domainsOf(assets []*models.Asset) []string {
	out := make([]string, 0, len(assets))
	for _, a := range assets {
		out = append(out, a.Domain)
	}
	return out
}

// checkpointAssetsColumn 读回老的大 JSON 列，用来验证它确实不再被写。
func checkpointAssetsColumn(t *testing.T, id string) (string, string) {
	t.Helper()
	db, err := openDB()
	if err != nil {
		t.Fatalf("openDB: %v", err)
	}
	defer db.Close()
	var assetsJSON, stageJSON string
	if err := db.QueryRow(`SELECT assets, stage_assets FROM task_checkpoints WHERE id = ?`, id).
		Scan(&assetsJSON, &stageJSON); err != nil {
		t.Fatalf("read legacy columns: %v", err)
	}
	return assetsJSON, stageJSON
}

func checkpointAssetRowCount(t *testing.T, id string) int {
	t.Helper()
	db, err := openDB()
	if err != nil {
		t.Fatalf("openDB: %v", err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM checkpoint_assets WHERE checkpoint_id = ?`, id).Scan(&n); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	return n
}

// seedLegacyCheckpoint 手工造一条“升级前”的 checkpoint：资产全塞在 assets 大列里，
// 各 stage 的快照同时出现在 stage_assets 映射和 assets 聚合中（老代码就是这么写的）。
func seedLegacyCheckpoint(t *testing.T, id string, aggregate []*models.Asset, stage map[string][]*models.Asset) {
	t.Helper()
	if err := SaveTaskCheckpoint(id, map[string]any{"targets": []string{"a.com"}}); err != nil {
		t.Fatalf("SaveTaskCheckpoint: %v", err)
	}
	aggJSON, _ := json.Marshal(aggregate)
	stageJSON, _ := json.Marshal(stage)
	db, err := openDB()
	if err != nil {
		t.Fatalf("openDB: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE task_checkpoints SET assets = ?, stage_assets = ? WHERE id = ?`,
		string(aggJSON), string(stageJSON), id); err != nil {
		t.Fatalf("seed legacy columns: %v", err)
	}
	// 拆分是按 checkpoint id 记忆的，同名 id 在同一进程里跑过就不会再拆。
	delete(checkpointAssetsMigrated, id)
}

// TestCheckpointAssetsGoToRowTable 锁定核心改动：资产写进 checkpoint_assets 行表，
// 老的 assets 大列一个字节都不再被写。
//
// 这条是性能的命根子。老写法每记一次结果就要把整列读出来、反序列化、追加、再序列化
// 写回，全程持着 checkpointMu：实测 124 源那轮跑到第 30 个目标时该列已 96MB，
// 按斜率跑满 723 个目标是 2.3GB，累计读写约 1.7TB——跑不完。如果哪天有人把某个写
// 路径改回去写 assets 列，这条测试要立刻红。
func TestCheckpointAssetsGoToRowTable(t *testing.T) {
	newCheckpointTestDB(t)
	if err := SaveTaskCheckpoint("rows-1", map[string]any{"targets": []string{"a.com", "b.com"}}); err != nil {
		t.Fatalf("SaveTaskCheckpoint: %v", err)
	}
	a := (&models.Asset{}).WithDomain("x.a.com")
	b := (&models.Asset{}).WithDomain("x.b.com")
	if err := CompleteTaskCheckpointTarget("rows-1", "a.com", []*models.Asset{a}); err != nil {
		t.Fatalf("complete a.com: %v", err)
	}
	if err := CompleteTaskCheckpointTarget("rows-1", "b.com", []*models.Asset{b}); err != nil {
		t.Fatalf("complete b.com: %v", err)
	}
	if assetsJSON, _ := checkpointAssetsColumn(t, "rows-1"); assetsJSON != "[]" {
		t.Fatalf("assets 大列被写了（应恒为 []）：%s", assetsJSON)
	}
	if n := checkpointAssetRowCount(t, "rows-1"); n != 2 {
		t.Fatalf("checkpoint_assets 行数 = %d, want 2（每个目标一行）", n)
	}
	cp, err := LoadTaskCheckpoint("rows-1")
	if err != nil {
		t.Fatalf("LoadTaskCheckpoint: %v", err)
	}
	if got := domainsOf(cp.Assets); !equalStrings(got, []string{"x.a.com", "x.b.com"}) {
		t.Fatalf("读回顺序/内容不对: %v", got)
	}
}

// TestCheckpointStageAssetsReplaceBySlot 验证 stage 快照的“整行替换”语义没变：
// 同一个 stage 重跑，旧快照必须消失，不能在聚合里留下两份。
func TestCheckpointStageAssetsReplaceBySlot(t *testing.T) {
	newCheckpointTestDB(t)
	if err := SaveTaskCheckpoint("stage-1", map[string]any{"target": "a.com"}); err != nil {
		t.Fatalf("SaveTaskCheckpoint: %v", err)
	}
	const key = "active:dnsrecord:a.com"
	first := (&models.Asset{}).WithDomain("first.a.com")
	second := (&models.Asset{}).WithDomain("second.a.com")
	state := CheckpointSourceState{Status: "success", Target: "a.com", Count: 1}
	if err := UpdateTaskCheckpointStage("stage-1", key, state, []*models.Asset{first}); err != nil {
		t.Fatalf("stage write 1: %v", err)
	}
	if err := UpdateTaskCheckpointStage("stage-1", key, state, []*models.Asset{second}); err != nil {
		t.Fatalf("stage write 2: %v", err)
	}
	if n := checkpointAssetRowCount(t, "stage-1"); n != 1 {
		t.Fatalf("同一 slot 应只剩一行，实际 %d 行", n)
	}
	cp, err := LoadTaskCheckpoint("stage-1")
	if err != nil {
		t.Fatalf("LoadTaskCheckpoint: %v", err)
	}
	if got := domainsOf(cp.Assets); !equalStrings(got, []string{"second.a.com"}) {
		t.Fatalf("聚合里应只有新快照，实际 %v", got)
	}
	if got := domainsOf(cp.StageAssets[key]); !equalStrings(got, []string{"second.a.com"}) {
		t.Fatalf("StageAssets 应只有新快照，实际 %v", got)
	}
}

// TestMigrateLegacyCheckpointAssetsKeepsEverything 是“资产要全”的核心保障：
// 升级前写的 checkpoint 第一次被写时会拆成行表，这个过程一条都不能丢、一条都不能重。
//
// 难点在于老的 assets 聚合列里**已经包含**各 stage 的快照。拆分时若不把 stage 那部分
// 摘出来单独成行，之后 stage 重跑按 slot 换行，聚合里那份旧值就永远删不掉，变成重复。
func TestMigrateLegacyCheckpointAssetsKeepsEverything(t *testing.T) {
	newCheckpointTestDB(t)
	const key = "active:dnsrecord:a.com"
	plain1 := (&models.Asset{}).WithDomain("plain1.a.com")
	plain2 := (&models.Asset{}).WithDomain("plain2.a.com")
	stageOld := (&models.Asset{}).WithDomain("stage-old.a.com")
	seedLegacyCheckpoint(t, "legacy-1",
		[]*models.Asset{plain1, plain2, stageOld},
		map[string][]*models.Asset{key: {stageOld}})

	// 触发拆分：追加一个新目标。
	fresh := (&models.Asset{}).WithDomain("fresh.a.com")
	if err := CompleteTaskCheckpointTarget("legacy-1", "a.com", []*models.Asset{fresh}); err != nil {
		t.Fatalf("CompleteTaskCheckpointTarget: %v", err)
	}
	assetsJSON, stageJSON := checkpointAssetsColumn(t, "legacy-1")
	if assetsJSON != "[]" || stageJSON != "{}" {
		t.Fatalf("拆分后老列应清空，实际 assets=%s stage_assets=%s", assetsJSON, stageJSON)
	}
	cp, err := LoadTaskCheckpoint("legacy-1")
	if err != nil {
		t.Fatalf("LoadTaskCheckpoint: %v", err)
	}
	// 顺序刻意保持与拆分前一致：纯追加部分在前，stage 快照在后，新追加的接最后。
	want := []string{"plain1.a.com", "plain2.a.com", "stage-old.a.com", "fresh.a.com"}
	if got := domainsOf(cp.Assets); !equalStrings(got, want) {
		t.Fatalf("拆分丢了或重了资产:\n got=%v\nwant=%v", got, want)
	}
	if got := domainsOf(cp.StageAssets[key]); !equalStrings(got, []string{"stage-old.a.com"}) {
		t.Fatalf("stage 快照没还原: %v", got)
	}

	// 拆分之后 stage 重跑，旧快照必须整行换掉，聚合里不能残留。
	stageNew := (&models.Asset{}).WithDomain("stage-new.a.com")
	if err := UpdateTaskCheckpointStage("legacy-1", key,
		CheckpointSourceState{Status: "success", Count: 1}, []*models.Asset{stageNew}); err != nil {
		t.Fatalf("UpdateTaskCheckpointStage: %v", err)
	}
	cp, err = LoadTaskCheckpoint("legacy-1")
	if err != nil {
		t.Fatalf("LoadTaskCheckpoint after stage rerun: %v", err)
	}
	got := domainsOf(cp.Assets)
	for _, d := range got {
		if d == "stage-old.a.com" {
			t.Fatalf("stage 旧快照没被换掉，聚合里出现重复: %v", got)
		}
	}
	wantAfter := []string{"plain1.a.com", "plain2.a.com", "fresh.a.com", "stage-new.a.com"}
	if !equalStrings(got, wantAfter) {
		t.Fatalf("stage 重跑后:\n got=%v\nwant=%v", got, wantAfter)
	}
}

// TestMigrateLegacyCheckpointAssetsRunsOnce 确认拆分是幂等的：多次写入只拆一次，
// 不会把同一批老资产反复搬进行表。
func TestMigrateLegacyCheckpointAssetsRunsOnce(t *testing.T) {
	newCheckpointTestDB(t)
	old := (&models.Asset{}).WithDomain("old.a.com")
	seedLegacyCheckpoint(t, "legacy-2", []*models.Asset{old}, map[string][]*models.Asset{})
	for i, target := range []string{"t1.com", "t2.com", "t3.com"} {
		asset := (&models.Asset{}).WithDomain(target)
		if err := CompleteTaskCheckpointTarget("legacy-2", target, []*models.Asset{asset}); err != nil {
			t.Fatalf("complete #%d: %v", i, err)
		}
	}
	cp, err := LoadTaskCheckpoint("legacy-2")
	if err != nil {
		t.Fatalf("LoadTaskCheckpoint: %v", err)
	}
	want := []string{"old.a.com", "t1.com", "t2.com", "t3.com"}
	if got := domainsOf(cp.Assets); !equalStrings(got, want) {
		t.Fatalf("老资产被搬了多次或丢了:\n got=%v\nwant=%v", got, want)
	}
}

// TestLoadTaskCheckpointMetaSkipsAssets 锁定轻量读法：状态字段照读，资产一条不读。
// 启动恢复和 stage 状态查询都走这条路，它们以前会把整轮资产拉进内存。
func TestLoadTaskCheckpointMetaSkipsAssets(t *testing.T) {
	newCheckpointTestDB(t)
	if err := SaveTaskCheckpoint("meta-1", map[string]any{"targets": []string{"a.com"}}); err != nil {
		t.Fatalf("SaveTaskCheckpoint: %v", err)
	}
	if err := UpdateTaskCheckpointSource("meta-1", "quake",
		CheckpointSourceState{Status: "success", Count: 1},
		[]*models.Asset{(&models.Asset{}).WithDomain("x.a.com")}); err != nil {
		t.Fatalf("UpdateTaskCheckpointSource: %v", err)
	}
	if err := CompleteTaskCheckpointTarget("meta-1", "a.com", nil); err != nil {
		t.Fatalf("CompleteTaskCheckpointTarget: %v", err)
	}
	full, err := LoadTaskCheckpoint("meta-1")
	if err != nil {
		t.Fatalf("LoadTaskCheckpoint: %v", err)
	}
	if len(full.Assets) != 1 {
		t.Fatalf("完整读法应有 1 条资产，实际 %d", len(full.Assets))
	}
	meta, err := LoadTaskCheckpointMeta("meta-1")
	if err != nil {
		t.Fatalf("LoadTaskCheckpointMeta: %v", err)
	}
	if len(meta.Assets) != 0 {
		t.Fatalf("meta 读法不该加载资产，实际 %d 条", len(meta.Assets))
	}
	if meta.SourceStates["quake"].Status != "success" {
		t.Fatalf("meta 读法丢了 source_states: %+v", meta.SourceStates)
	}
	if len(meta.DoneTargets) != 1 || meta.DoneTargets[0] != "a.com" {
		t.Fatalf("meta 读法丢了 done_targets: %v", meta.DoneTargets)
	}

	list, err := ListRunningTaskCheckpoints()
	if err != nil {
		t.Fatalf("ListRunningTaskCheckpoints: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("待恢复列表应有 1 条，实际 %d", len(list))
	}
	if len(list[0].Assets) != 0 {
		t.Fatalf("待恢复列表不该加载资产（升级前会 OOM），实际 %d 条", len(list[0].Assets))
	}
	if list[0].Request == "" {
		t.Fatal("待恢复列表必须带上 request，否则没法重放")
	}
}

// TestLoadTaskCheckpointStageAssetsFallsBackToLegacy 覆盖“老 checkpoint 还没被写过”
// 的情况：此时 stage 快照只存在于老列里，按 slot 查行表会落空，必须回落。
func TestLoadTaskCheckpointStageAssetsFallsBackToLegacy(t *testing.T) {
	newCheckpointTestDB(t)
	const key = "active:dnsrecord:a.com"
	legacy := (&models.Asset{}).WithDomain("legacy.a.com")
	seedLegacyCheckpoint(t, "legacy-3",
		[]*models.Asset{legacy},
		map[string][]*models.Asset{key: {legacy}})
	got, err := LoadTaskCheckpointStageAssets("legacy-3", key)
	if err != nil {
		t.Fatalf("LoadTaskCheckpointStageAssets: %v", err)
	}
	if d := domainsOf(got); !equalStrings(d, []string{"legacy.a.com"}) {
		t.Fatalf("没能从老列回落读到 stage 快照: %v", d)
	}
	// 拆分之后再读，走的是行表，结果必须一致。
	if err := CompleteTaskCheckpointTarget("legacy-3", "a.com", nil); err != nil {
		t.Fatalf("CompleteTaskCheckpointTarget: %v", err)
	}
	got, err = LoadTaskCheckpointStageAssets("legacy-3", key)
	if err != nil {
		t.Fatalf("LoadTaskCheckpointStageAssets after migrate: %v", err)
	}
	if d := domainsOf(got); !equalStrings(d, []string{"legacy.a.com"}) {
		t.Fatalf("拆分后 stage 快照读不到了: %v", d)
	}
}
