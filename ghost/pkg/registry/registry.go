// Package registry 集中注册所有数据源与引擎，供 main 调用
package registry

import (
	"github.com/hquip/agent_ai/pkg/engine/fofa"
	"github.com/hquip/agent_ai/pkg/engine/hunter"
	"github.com/hquip/agent_ai/pkg/engine/quake"
	enginsh "github.com/hquip/agent_ai/pkg/engine/shodan"
	"github.com/hquip/agent_ai/pkg/engine/zerozone"
	enginzm "github.com/hquip/agent_ai/pkg/engine/zoomeye"
	enscansource "github.com/hquip/agent_ai/pkg/enscan/source"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/hquip/agent_ai/pkg/source/abusech"
	"github.com/hquip/agent_ai/pkg/source/abuseipdb"
	"github.com/hquip/agent_ai/pkg/source/anubis"
	"github.com/hquip/agent_ai/pkg/source/app_market_search"
	"github.com/hquip/agent_ai/pkg/source/asn_recon"
	"github.com/hquip/agent_ai/pkg/source/bdziyi"
	"github.com/hquip/agent_ai/pkg/source/beianx"
	"github.com/hquip/agent_ai/pkg/source/bevigil"
	"github.com/hquip/agent_ai/pkg/source/bgp_he"
	"github.com/hquip/agent_ai/pkg/source/bgpview"
	"github.com/hquip/agent_ai/pkg/source/binaryedge"
	"github.com/hquip/agent_ai/pkg/source/bing"
	"github.com/hquip/agent_ai/pkg/source/bufferover"
	"github.com/hquip/agent_ai/pkg/source/builtwith"
	"github.com/hquip/agent_ai/pkg/source/censys"
	"github.com/hquip/agent_ai/pkg/source/certspotter"
	"github.com/hquip/agent_ai/pkg/source/chaos"
	"github.com/hquip/agent_ai/pkg/source/chinaz"
	"github.com/hquip/agent_ai/pkg/source/ci_secret_search"
	"github.com/hquip/agent_ai/pkg/source/cloud_bucket"
	"github.com/hquip/agent_ai/pkg/source/company_structure_api"
	"github.com/hquip/agent_ai/pkg/source/ct_log"
	"github.com/hquip/agent_ai/pkg/source/cve_match"
	"github.com/hquip/agent_ai/pkg/source/darknet/ahmia_search"
	"github.com/hquip/agent_ai/pkg/source/darknet/github_secrets"
	"github.com/hquip/agent_ai/pkg/source/darknet/intelx_leaks"
	"github.com/hquip/agent_ai/pkg/source/darknet/leak_aggregator"
	"github.com/hquip/agent_ai/pkg/source/darknet/leak_index"
	"github.com/hquip/agent_ai/pkg/source/darknet/ransomware_live"
	"github.com/hquip/agent_ai/pkg/source/darknet/telegram_leaks"
	"github.com/hquip/agent_ai/pkg/source/darknet/tor_intel"
	"github.com/hquip/agent_ai/pkg/source/darkweb"
	"github.com/hquip/agent_ai/pkg/source/daydaymap"
	"github.com/hquip/agent_ai/pkg/source/digitorus"
	"github.com/hquip/agent_ai/pkg/source/dnsdumpster"
	"github.com/hquip/agent_ai/pkg/source/email_regex"
	"github.com/hquip/agent_ai/pkg/source/employee_dork"
	"github.com/hquip/agent_ai/pkg/source/engine_adapter"
	"github.com/hquip/agent_ai/pkg/source/fullhunt"
	"github.com/hquip/agent_ai/pkg/source/gitee_code"
	"github.com/hquip/agent_ai/pkg/source/github_code"
	"github.com/hquip/agent_ai/pkg/source/gitlab_code"
	"github.com/hquip/agent_ai/pkg/source/grayhatwarfare"
	"github.com/hquip/agent_ai/pkg/source/greynoise"
	"github.com/hquip/agent_ai/pkg/source/hackertarget"
	"github.com/hquip/agent_ai/pkg/source/hibp"
	"github.com/hquip/agent_ai/pkg/source/icplishi"
	"github.com/hquip/agent_ai/pkg/source/icpsearch"
	"github.com/hquip/agent_ai/pkg/source/intelx"
	"github.com/hquip/agent_ai/pkg/source/internetdb"
	"github.com/hquip/agent_ai/pkg/source/ip138"
	"github.com/hquip/agent_ai/pkg/source/ipinfo"
	"github.com/hquip/agent_ai/pkg/source/ipv6_pii_scan"
	"github.com/hquip/agent_ai/pkg/source/js_endpoints"
	"github.com/hquip/agent_ai/pkg/source/leakix"
	"github.com/hquip/agent_ai/pkg/source/maltiverse"
	"github.com/hquip/agent_ai/pkg/source/misc_apis"
	"github.com/hquip/agent_ai/pkg/source/misc_apis2"
	"github.com/hquip/agent_ai/pkg/source/netcraft"
	"github.com/hquip/agent_ai/pkg/source/netdisk_search"
	"github.com/hquip/agent_ai/pkg/source/netlas"
	"github.com/hquip/agent_ai/pkg/source/onyphe"
	"github.com/hquip/agent_ai/pkg/source/otx"
	"github.com/hquip/agent_ai/pkg/source/path_pivot"
	"github.com/hquip/agent_ai/pkg/source/pii_scan"
	"github.com/hquip/agent_ai/pkg/source/postman_leak"
	"github.com/hquip/agent_ai/pkg/source/ransomlook"
	"github.com/hquip/agent_ai/pkg/source/rapiddns"
	"github.com/hquip/agent_ai/pkg/source/secret_scan"
	"github.com/hquip/agent_ai/pkg/source/securitytrails"
	"github.com/hquip/agent_ai/pkg/source/sitedossier"
	"github.com/hquip/agent_ai/pkg/source/source_map_leak"
	"github.com/hquip/agent_ai/pkg/source/subdomaincenter"
	"github.com/hquip/agent_ai/pkg/source/supply/auto"
	supplygh "github.com/hquip/agent_ai/pkg/source/supply/github_org"
	"github.com/hquip/agent_ai/pkg/source/supply/pivots"
	"github.com/hquip/agent_ai/pkg/source/supply/vendor"
	"github.com/hquip/agent_ai/pkg/source/threatbook"
	"github.com/hquip/agent_ai/pkg/source/threatminer"
	"github.com/hquip/agent_ai/pkg/source/tianyancha_public"
	"github.com/hquip/agent_ai/pkg/source/urlscan"
	"github.com/hquip/agent_ai/pkg/source/virustotal"
	"github.com/hquip/agent_ai/pkg/source/wayback"
	"github.com/hquip/agent_ai/pkg/source/wayback_params"
	"github.com/hquip/agent_ai/pkg/source/whois_reverse"
	"github.com/hquip/agent_ai/pkg/source/zerozone_extra"
	"github.com/hquip/agent_ai/pkg/source/zerozone_mobile"
)

// AllSources 构造并返回全部数据源
func AllSources() map[string]source.Source {
	m := make(map[string]source.Source)

	// 引擎（通过 engine_adapter 适配为 source.Source）
	m["fofa"] = engine_adapter.New("fofa", fofa.NewFOFA())
	m["hunter"] = engine_adapter.New("hunter", hunter.NewHunter())
	m["quake"] = engine_adapter.New("quake", quake.NewQuake())
	// shodan 通过 engine_adapter 暴露（同时挂 "shodan_engine" 兼容旧名）
	shodanAdapter := engine_adapter.New("shodan", enginsh.NewShodan())
	m["shodan_engine"] = shodanAdapter
	m["zerozone"] = engine_adapter.New("zerozone", zerozone.NewZeroZone())
	m["zerozone_mobile"] = zerozone_mobile.New()
	// zoomeye 同理
	zoomeyeAdapter := engine_adapter.New("zoomeye", enginzm.NewZoomEye())
	m["zoomeye_engine"] = zoomeyeAdapter

	// 被动 / 主动 数据源
	m["abusech"] = abusech.NewAbuseCH()
	m["abuseipdb"] = abuseipdb.NewAbuseIPDB()
	m["aiqicha"] = enscansource.NewAiqicha()
	m["app_market_search"] = app_market_search.NewAppMarketSearch()
	m["asn_recon"] = asn_recon.NewASNRecon()
	m["bdziyi_fofa"] = bdziyi.NewBDZiyiFOFA()
	m["bdziyi_icp"] = bdziyi.NewBDZiyiICP()
	m["bdziyi_ze"] = bdziyi.NewBDZiyiZE()
	m["beianx"] = beianx.NewBeianx()
	m["bgp_he"] = bgp_he.NewBGPHE()
	m["bgpview"] = bgpview.NewBGPView()
	m["anubis"] = anubis.NewAnubis()
	m["darkweb"] = darkweb.NewDarkWeb()
	m["ransomlook"] = ransomlook.NewRansomLook()
	m["bing"] = bing.NewBing()
	m["ip138"] = ip138.NewIP138()
	m["bevigil"] = bevigil.NewBeVigil()
	m["binaryedge"] = binaryedge.NewBinaryEdge()
	m["bufferover"] = bufferover.NewBufferover()
	m["builtwith"] = builtwith.NewBuiltWith()
	m["digitorus"] = digitorus.NewDigitorus()
	m["grayhatwarfare"] = grayhatwarfare.NewGrayHatWarfare()
	m["netcraft"] = netcraft.NewNetcraft()
	m["sitedossier"] = sitedossier.NewSiteDossier()
	m["subdomaincenter"] = subdomaincenter.NewSubdomainCenter()
	m["threatbook"] = threatbook.NewThreatBook()
	m["censys"] = censys.NewCensys()
	m["certspotter"] = certspotter.NewCertSpotter()
	m["chaos"] = chaos.NewChaos()
	m["chinaz"] = chinaz.NewChinaz()
	m["ci_secret_search"] = ci_secret_search.NewCISecretSearch()
	m["cloud_bucket"] = cloud_bucket.NewCloudBucket()
	m["company_structure_api"] = company_structure_api.NewCompanyStructureAPI()
	m["ct_log"] = ct_log.NewCTLog()
	m["cve_match"] = cve_match.NewCVEMatch()
	m["daydaymap"] = daydaymap.NewDayDayMap()
	m["dnsdumpster"] = dnsdumpster.NewDNSDumpster()
	m["email_regex"] = email_regex.NewEmailRegex()
	m["employee_dork"] = employee_dork.NewEmployeeDork()
	m["fullhunt"] = fullhunt.NewFullHunt()
	m["gitee_code"] = gitee_code.NewGiteeCode()
	m["github_code"] = github_code.NewGitHubCode()
	m["gitlab_code"] = gitlab_code.NewGitLabCode()
	m["greynoise"] = greynoise.NewGreyNoise()
	m["hackertarget"] = hackertarget.NewHackerTarget()
	m["hibp"] = hibp.NewHIBP()
	m["icp_search"] = icpsearch.NewICPSearch()
	m["icplishi"] = icplishi.NewICPLishi()
	m["intelx"] = intelx.NewIntelX()
	m["internetdb"] = internetdb.NewInternetDB()
	m["ipinfo"] = ipinfo.NewIPInfo()
	m["ipv6_pii_scan"] = ipv6_pii_scan.NewIPv6PIIScan()
	m["js_endpoints"] = js_endpoints.NewJSEndpoints()
	m["leakix"] = leakix.NewLeakIX()
	m["maltiverse"] = maltiverse.NewMaltiverse()
	m["netdisk_search"] = netdisk_search.NewNetdiskSearch()
	m["netlas"] = netlas.NewNetlas()
	m["onyphe"] = onyphe.NewOnyphe()
	m["otx"] = otx.NewOTX()
	m["pii_scan"] = pii_scan.NewPIIScan()
	m["postman_leak"] = postman_leak.NewPostmanLeak()
	m["rapiddns"] = rapiddns.NewRapidDNS()
	m["secret_scan"] = secret_scan.NewSecretScan()
	m["securitytrails"] = securitytrails.NewSecurityTrails()
	m["shodan"] = shodanAdapter // 走 engine_adapter，正确接收 engines.shodan.key
	m["source_map_leak"] = source_map_leak.NewSourceMapLeak()
	m["threatminer"] = threatminer.NewThreatMiner()
	m["tianyancha_public"] = tianyancha_public.NewTianyanchaPublic()
	m["urlscan"] = urlscan.NewURLScan()
	m["virustotal"] = virustotal.NewVirusTotal()
	m["wayback_params"] = wayback_params.NewWaybackParams()
	m["whois_reverse"] = whois_reverse.NewWhoisReverse()
	m["zoomeye"] = zoomeyeAdapter // 走 engine_adapter，正确接收 engines.zoomeye.key

	// darknet 系列
	m["ahmia_search"] = ahmia_search.NewAhmiaSearch()
	m["github_secrets"] = github_secrets.NewGitHubSecrets()
	m["intelx_leaks"] = intelx_leaks.NewIntelXLeaks()
	m["leak_index"] = leak_index.NewLeakIndex()
	// leak_aggregator 一次反查：本地 leak_index + intelx_leaks + ransomware_live
	// + HIBP + psbdmp + proxynova_combo + breachdirectory
	m["leak_aggregator"] = leak_aggregator.NewLeakAggregator(
		leak_index.NewLeakIndex(),
		intelx_leaks.NewIntelXLeaks(),
		ransomware_live.NewRansomwareLive(),
		hibp.NewHIBP(),
		misc_apis2.NewPsbdmp(),
		misc_apis2.NewProxyNovaCombo(),
		misc_apis.NewBreachDirectory(),
	)
	m["ransomware_live"] = ransomware_live.NewRansomwareLive()
	m["telegram_leaks"] = telegram_leaks.NewTelegramLeaks()
	m["tor_intel"] = tor_intel.NewTorIntel()

	// misc_apis 系列（20+）
	m["commoncrawl"] = misc_apis.NewCommonCrawl()
	m["dnslytics"] = misc_apis.NewDNSlytics()
	m["viewdns"] = misc_apis.NewViewDNS()
	m["robtex"] = misc_apis.NewRobtex()
	m["ripestat"] = misc_apis.NewRIPEstat()
	m["rdap"] = misc_apis.NewRDAP()
	m["publicwww"] = misc_apis.NewPublicWWW()
	m["pulsedive"] = misc_apis.NewPulsedive()
	m["pdns_circl"] = misc_apis.NewPDNSCircl()
	m["pdns_mnemonic"] = misc_apis.NewPDNSMnemonic()
	m["emailrep"] = misc_apis.NewEmailRep()
	m["hunter_io"] = misc_apis.NewHunterIO()
	m["hunter_verify"] = misc_apis.NewHunterVerify()
	m["hudsonrock"] = misc_apis.NewHudsonRock()
	m["hunt_io"] = misc_apis.NewHuntIO()
	m["greynoise_community"] = misc_apis.NewGreyNoiseCommunity()
	m["github_commits"] = misc_apis.NewGitHubCommits()
	m["driftnet"] = misc_apis.NewDriftnet()
	m["ddosecrets"] = misc_apis.NewDDoSecrets()
	m["breachdirectory"] = misc_apis.NewBreachDirectory()

	// 新增：路径反查 / Wayback / 0zone 扩展 / 供应链
	m["path_pivot"] = path_pivot.New()
	m["wayback"] = wayback.New()
	m["zerozone_extra"] = zerozone_extra.New()
	m["zerozone_domain"] = zerozone_extra.NewFor("zerozone_domain", "domain")
	m["zerozone_code"] = zerozone_extra.NewFor("zerozone_code", "code")
	m["supply_pivots"] = pivots.New()
	m["supply_auto"] = auto.New()
	m["supply_vendor"] = vendor.New()
	m["supply_github_org"] = supplygh.New()

	// misc_apis2 系列
	m["pgpkeys"] = misc_apis2.NewPGPKeys()
	m["psbdmp"] = misc_apis2.NewPsbdmp()
	m["proxynova_combo"] = misc_apis2.NewProxyNovaCombo()
	m["qichacha"] = enscansource.NewQichacha()
	m["skymem"] = misc_apis2.NewSkyMem()
	m["tianyancha"] = enscansource.NewTianyancha()
	m["validin"] = misc_apis2.NewValidin()
	m["searchengine"] = misc_apis2.NewSearchEngine()
	m["shodan_enrich"] = misc_apis2.NewShodanEnrich()
	m["opencorporates"] = misc_apis2.NewOpenCorporates()

	return m
}
