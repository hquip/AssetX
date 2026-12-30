package zerozone_extra

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tidwall/gjson"
)

const dailyModuleBudget = 250

type moduleBudget struct {
	Day          string `json:"day"`
	Used         int    `json:"used"`
	Requests     int    `json:"requests"`
	ProviderUsed int    `json:"provider_used"`
}

var moduleLocks sync.Map

func quotaDay(now time.Time) string {
	return now.In(time.FixedZone("Asia/Shanghai", 8*3600)).Format("2006-01-02")
}
func budgetFile(directory, key, module string) string {
	return filepath.Join(directory, fmt.Sprintf("%x.json", sha256.Sum256([]byte(key+"\x00"+module))))
}
func writeModuleBudget(path string, state moduleBudget) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), "budget-*.tmp")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(encoded)
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(name, path)
}
func reserveModuleBudget(ctx context.Context, directory, key, module string, now time.Time) (func(string) error, error) {
	path := budgetFile(directory, key, module)
	value, _ := moduleLocks.LoadOrStore(path, &sync.Mutex{})
	lock := value.(*sync.Mutex)
	lock.Lock()
	if err := ctx.Err(); err != nil {
		lock.Unlock()
		return nil, err
	}
	state := moduleBudget{Day: quotaDay(now)}
	if encoded, err := os.ReadFile(path); err == nil {
		if err = json.Unmarshal(encoded, &state); err != nil {
			lock.Unlock()
			return nil, fmt.Errorf("invalid persisted API budget")
		}
	} else if !os.IsNotExist(err) {
		lock.Unlock()
		return nil, fmt.Errorf("cannot read persisted API budget")
	}
	if state.Day != quotaDay(now) {
		state = moduleBudget{Day: quotaDay(now)}
	}
	if state.Used >= dailyModuleBudget {
		lock.Unlock()
		return nil, fmt.Errorf("0.zone %s daily API budget reached (%d/%d); partial results preserved", module, state.Used, dailyModuleBudget)
	}
	state.Used++
	state.Requests++
	if err := writeModuleBudget(path, state); err != nil {
		lock.Unlock()
		return nil, fmt.Errorf("cannot reserve persistent API budget")
	}
	return func(response string) error {
		defer lock.Unlock()
		usage := strings.Split(gjson.Get(response, "today_api_search_count."+module).String(), "/")
		if len(usage) == 2 {
			if used, err := strconv.Atoi(usage[0]); err == nil {
				state.ProviderUsed = used
				if used > state.Used {
					state.Used = used
				}
			}
		}
		code := gjson.Get(response, "code").String()
		if code != "0" && code != "200" {
			message := strings.ToLower(gjson.Get(response, "message").String() + " " + gjson.Get(response, "msg").String())
			for _, term := range []string{"免费查询次数", "次数超限", "次数用尽", "额度", "quota", "余额", "积分", "耗尽"} {
				if strings.Contains(message, term) {
					state.Used = dailyModuleBudget
					break
				}
			}
		}
		return writeModuleBudget(path, state)
	}, nil
}
