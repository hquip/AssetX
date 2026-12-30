package zerozone_extra

import (
	"context"
	"testing"
	"time"
)

func TestPersistentBudgetsAreSeparateAndResumeNextDay(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 10, 13, 10, 0, 0, 0, time.UTC)
	finish, err := reserveModuleBudget(context.Background(), dir, "fixture", "domain", now)
	if err != nil {
		t.Fatal(err)
	}
	if err = finish(`{"code":0,"today_api_search_count":{"domain":"249/250"}}`); err != nil {
		t.Fatal(err)
	}
	finish, err = reserveModuleBudget(context.Background(), dir, "fixture", "domain", now)
	if err != nil {
		t.Fatal(err)
	}
	_ = finish(`{"code":0}`)
	if _, err = reserveModuleBudget(context.Background(), dir, "fixture", "domain", now); err == nil {
		t.Fatal("daily quota exceeded")
	}
	finish, err = reserveModuleBudget(context.Background(), dir, "fixture", "code", now)
	if err != nil {
		t.Fatal("domain quota blocked code module")
	}
	_ = finish(`{"code":0}`)
	finish, err = reserveModuleBudget(context.Background(), dir, "fixture", "domain", now.Add(24*time.Hour))
	if err != nil {
		t.Fatal("next day did not reset")
	}
	_ = finish(`{"code":0}`)
}
func TestCodeContentMentioningQuotaDoesNotStopBudget(t *testing.T) {
	dir := t.TempDir()
	finish, err := reserveModuleBudget(context.Background(), dir, "fixture", "code", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_ = finish(`{"code":0,"message":"success","data":[{"code_detail":"账户积分不足 quota"}]}`)
	finish, err = reserveModuleBudget(context.Background(), dir, "fixture", "code", time.Now())
	if err != nil {
		t.Fatal("content mistaken for API quota error")
	}
	_ = finish(`{"code":0}`)
}
