// 静态资源响应头与 MIME：只影响「Go 直接托管前端产物」这条部署路（IDP_WEB_DIST）。
//
// nginx 路（web/idp-web/nginx.conf）的同类规则已经写好且逐条对过：.wasm 显式
// application/wasm、.riv octet-stream + no-cache、/assets 长缓存、index.html
// no-cache。本文件让两条部署路**行为一致** —— 之前 Go 直托管路是裸的，
// 差异正是「部分用户只见静态图」里最经典的坑。
package router

import (
	"mime"
	"strings"

	"github.com/gogf/gf/v2/net/ghttp"
)

// ensureStaticMime 把 .wasm/.riv 的 Content-Type 在进程内钉死。
//
// Go 托管静态文件走 http.ServeContent，Content-Type 由 mime.TypeByExtension
// 决定：Go 内置表里 .wasm → application/wasm，但 mime 包会**优先**查另一张
// 可变表 —— Windows 上那张表由注册表（HKCR\...\Content Type）填充，
// 任何机器上有软件把 .wasm 的注册表项写歪，部署在这台机器上的服务
// 就会发出错误 MIME。WebAssembly.instantiateStreaming 会校验 MIME，
// 不对就退化成整段 arrayBuffer 编译（慢且留告警）。AddExtensionType 写入的
// 正是那张可变表，优先级最高，把平台差异钉死。
//
// .riv 没有内置类型，登记成 octet-stream 避免落到内容探测。
// 出错只可能来自扩展名格式（写死的字面量不会错），忽略返回值。
func ensureStaticMime() {
	_ = mime.AddExtensionType(".wasm", "application/wasm")
	_ = mime.AddExtensionType(".riv", "application/octet-stream")
}

// bindStaticHeaders 给静态资源补 Cache-Control。必须在静态文件服务**之前**
// 执行 —— ghttp 的优先级是 Static File > Dynamic Service，中间件挂在动态链上
// 碰不到静态请求；HookBeforeServe 恰好是唯一在静态分支前开火的钩子
// （见 gf net/ghttp ghttp_server_handler.go 的调用顺序）。
func bindStaticHeaders(s *ghttp.Server) {
	s.BindHookHandler("/*", ghttp.HookBeforeServe, setStaticCacheHeaders)
}

// setStaticCacheHeaders 的规则与 nginx.conf 一一对齐：
//
//   - /assets/*      构建产物带内容 hash → 一年 + immutable
//   - /rive/*        固定文件名、不带 hash（.riv 与海报 png）→ no-cache，
//                    保证换素材后用户端不会继续放旧动画/旧海报
//   - 其余非 API 路径  最终都是 index.html 或 SPA 路由 → no-cache，
//                    否则发版后用户手里是旧 index.html，引用的旧 hash chunk
//                    已被清理，动态 import 直接 404（登录页白屏的一类根因）
//   - API/OIDC/健康检查路径一律不碰：响应头属于各控制器与协议的领地
//
// 只处理 GET/HEAD；写响应头的动作对静态文件服务（http.ServeContent）安全，
// 它不会覆盖调用方已经设置的 Cache-Control。
func setStaticCacheHeaders(r *ghttp.Request) {
	if r.Method != "GET" && r.Method != "HEAD" {
		return
	}
	p := r.URL.Path
	if isBackendPath(p) {
		return
	}
	switch {
	case strings.HasPrefix(p, "/assets/"):
		r.Response.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	case strings.HasPrefix(p, "/rive/"):
		r.Response.Header().Set("Cache-Control", "no-cache")
	default:
		r.Response.Header().Set("Cache-Control", "no-cache")
	}
}

// isBackendPath 判断一条路径是否属于后端（API / OIDC / 发现文档 / 探活）。
// 与 registerWeb 里 BindStatusHandler 的前缀清单保持同一套口径，
// 新增后端前缀时两处要一起改。
func isBackendPath(p string) bool {
	return strings.HasPrefix(p, "/api") ||
		strings.HasPrefix(p, "/oauth2") ||
		strings.HasPrefix(p, "/.well-known") ||
		strings.HasPrefix(p, "/healthz")
}
