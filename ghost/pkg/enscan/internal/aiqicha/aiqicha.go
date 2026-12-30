package aiqicha

/* Aiqicha By Keac
 * admin@wgpsec.org
 */
import (
	"fmt"
	urlTool "net/url"
	"strconv"
	"strings"

	"github.com/hquip/agent_ai/pkg/enscan/common"
	"github.com/hquip/agent_ai/pkg/enscan/common/gologger"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

type AQC struct {
	Options *common.ENOptions
}

// AdvanceFilter 筛选过滤
func (h *AQC) AdvanceFilter(name string) ([]gjson.Result, error) {
	//urls := "https://aiqicha.baidu.com/s?q=" + urlTool.QueryEscape(name) + "&t=0"
	urls := "https://www.aiqicha.com/m/advanceFilterAjax?q=" + urlTool.QueryEscape(name) + "&t=0&p=1&s=10&f={}"
	content := h.req(urls)
	content = strings.ReplaceAll(content, "<em>", "⌈")
	content = strings.ReplaceAll(content, "<\\/em>", "⌋")
	//rq, _ := pageParseJson(content)
	//enList := rq.Get("resultList").Array()
	enList := gjson.Get(content, "data.resultList").Array()
	if len(enList) == 0 {
		urls = "https://aiqicha.baidu.com/s/advanceFilterAjax?q=" + urlTool.QueryEscape(name) + "&p=1&s=10&f={}"
		content = h.req(urls)
		content = strings.ReplaceAll(content, "<em>", "⌈")
		content = strings.ReplaceAll(content, "<\\/em>", "⌋")
		enList = gjson.Get(content, "data.resultList").Array()
	}

	if len(enList) == 0 {
		gologger.Debug().Str("查询请求", name).Msg(content)
		return enList, fmt.Errorf("【AQC】没有查询到关键词 ⌈%s⌋", name)
	}
	//advanceFilterAjax 接口特殊处理
	ddw := gjson.Get(content, "ddw").Int()
	if ddw == 1 || ddw == 2 {
		for i, v := range enList {
			s, _ := sjson.Set(v.Raw, "pid", transformNumber(v.Get("pid").String(), ddw))
			enList[i] = gjson.Parse(s)
		}
	}
	return enList, nil
}

func (h *AQC) GetENMap() map[string]*common.EnsGo {
	return getENMap()
}

func (h *AQC) GetEnsD() common.ENsD {
	ensD := common.ENsD{Name: h.Options.KeyWord, Pid: h.Options.CompanyID, Op: h.Options}
	return ensD
}

func (h *AQC) GetCompanyBaseInfoById(pid string) (gjson.Result, map[string]*common.EnsGo) {
	// 企业基本信息
	urls := "https://www.aiqicha.com/detail/basicAllDataAjax?pid=" + pid
	baseRes := h.req(urls)
	res := gjson.Get(baseRes, "data.basicData")
	if !res.Exists() {
		urls = "https://aiqicha.baidu.com/detail/basicAllDataAjax?pid=" + pid
		baseRes = h.req(urls)
		res = gjson.Get(baseRes, "data.basicData")
	}
	// 修复没有pid的问题
	r, _ := sjson.Set(res.Raw, "pid", pid)
	res = gjson.Parse(r)
	//初始化ENMap
	ensInfoMap := getENMap()
	// 获取企业信息列表
	enInfoUrl := "https://www.aiqicha.com/compdata/navigationListAjax?pid=" + pid
	enInfoRes := h.req(enInfoUrl)
	if gjson.Get(enInfoRes, "status").String() != "0" {
		enInfoUrl = "https://aiqicha.baidu.com/compdata/navigationListAjax?pid=" + pid
		enInfoRes = h.req(enInfoUrl)
	}
	// 初始化数量数据
	if gjson.Get(enInfoRes, "status").String() == "0" {
		for _, s := range gjson.Get(enInfoRes, "data").Array() {
			for _, t := range s.Get("children").Array() {
				resId := t.Get("id").String()
				// 判断内容是否在enscan支持范围内
				if _, ok := enMapping[resId]; ok {
					resId = enMapping[resId]
				}
				es := ensInfoMap[resId]
				if es == nil {
					es = &common.EnsGo{}
				}
				//gologger.Debug().Msgf("【AQC】数量" + t.Get("name").String() + "|" + t.Get("total").String() + "|" + t.Get("id").String())
				es.Name = t.Get("name").String()
				es.Total = t.Get("total").Int()
				es.Available = t.Get("avaliable").Int()
				ensInfoMap[t.Get("id").String()] = es
			}
		}
	} else {
		gologger.Error().Msg("初始化数量失败！")
		gologger.Debug().Str("pid", pid).Msgf("%s", enInfoRes)
	}
	return res, ensInfoMap
}

// GetInfoByPage 分页获取信息
func (h *AQC) GetInfoByPage(pid string, page int, em *common.EnsGo) (info common.InfoPage, err error) {
	baseURL := "https://www.aiqicha.com/"
	fallbackBaseURL := "https://aiqicha.baidu.com/"
	if em.Api == "detail/icpinfoAjax" {
		baseURL, fallbackBaseURL = fallbackBaseURL, baseURL
	}
	urls := baseURL + em.Api + "?size=10&pid=" + pid + "&p=" + strconv.Itoa(page)
	content := h.req(urls)
	data := gjson.Get(content, "data")
	if !data.Exists() {
		urls = fallbackBaseURL + em.Api + "?size=10&pid=" + pid + "&p=" + strconv.Itoa(page)
		content = h.req(urls)
		data = gjson.Get(content, "data")
	}
	// 空响应是"被拦截/断连"的最强信号(零误报)：req 在验证码风控、Cookie 失效(302)、
	// 403/401、EOF 断连时统一返回空串。返回可识别 error 让上层(尤其股权穿透)能据此熔断，
	// 而不是把它当成"该公司真的没数据"继续对剩余子公司发无效请求、加重风控。
	// 注意：返回了 JSON 但 list 为空(真的没数据)不在此列——那时 content 非空。
	if content == "" {
		return info, fmt.Errorf("【AQC】请求被拦截或断连(空响应)，疑似验证码风控/Cookie失效/网络中断: pid=%s api=%s", pid, em.Api)
	}
	// ddw 是爱企查对返回 pid 的数字混淆标记(1/2)，需还原成真实 pid 才能用于后续详情/穿透查询。
	// 与 AdvanceFilter 保持一致地读取顶层 ddw；缺失或为 0 时 decodeListPids 不做改动。
	ddw := gjson.Get(content, "ddw").Int()
	// 判断投资关系一个获取的特殊值
	if em.Api == "relations/relationalMapAjax" {
		data = gjson.Get(content, "data.investRecordData")
	}
	if em.Api == "stockchart/stockchartAjax" {
		listData := append(gjson.Get(content, "data.shareholdersData.list").Array(), gjson.Get(content, "data.investRecordData.list").Array()...)
		listData = decodeListPids(listData, ddw)
		info = common.InfoPage{
			Size:  int64(len(listData)),
			Total: gjson.Get(content, "data.shareholdersData.total").Int() + gjson.Get(content, "data.investRecordData.total").Int(),
			Data:  listData,
		}
		return info, err
	}
	listData := decodeListPids(data.Get("list").Array(), ddw)
	// 处理下ICP备案把他换成多行
	if em.Api == "detail/icpinfoAjax" {
		var tmp []gjson.Result
		for _, y := range listData {
			for _, o := range y.Get("domain").Array() {
				valueTmp, _ := sjson.Set(y.Raw, "domain", o.String())
				tmpHomeSite := y.Get("homeSite").Array()
				tmpStr := ""
				if len(tmpHomeSite) > 0 {
					tmpStr = tmpHomeSite[0].String()
				}
				valueTmp, _ = sjson.Set(valueTmp, "homeSite", tmpStr)
				tmp = append(tmp, gjson.Parse(valueTmp))
			}
		}
		listData = tmp
	}
	info = common.InfoPage{
		Size:  data.Get("size").Int(),
		Total: data.Get("total").Int(),
		Data:  listData,
	}
	return info, err
}
