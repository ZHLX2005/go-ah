// 静态资源响应头与 MIME 的钉子测试（Go 直托管路，IDP_WEB_DIST）。
//
// 背景：「部分用户只见静态图」排查里最经典的一类根因是部署路差异 ——
// .wasm 的 Content-Type 错了流式编译退化、.riv/index.html 缓存头缺失导致
// 发版后用户端拿着旧资源。nginx 路的规则在 web/idp-web/nginx.conf 里，
// Go 路的行为由 static_headers.go 对齐，这里用真实 HTTP 请求逐条钉住。
//
// 全程只请求静态文件与 404 的 API 路径，不碰数据库。
package router_test

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestStaticCacheHeadersAndMime(t *testing.T) {
	dist := t.TempDir()
	writeDist := func(rel, content string) {
		t.Helper()
		path := filepath.Join(dist, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeDist("index.html", "<html>idp</html>")
	writeDist("assets/app-h1h2h3.js", "console.log(1)")
	writeDist("assets/rive-abc123.wasm", "fake wasm bytes")
	writeDist("rive/login-characters.riv", "fake riv bytes")

	srv := startServerWithDist(t, dist)

	fetchHead := func(path string) *http.Response {
		t.Helper()
		resp, err := http.Get(srv.base + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		// 读掉 body，连接才能被复用
		_, _ = io.ReadAll(resp.Body)
		return resp
	}

	t.Run("wasm 必须是 application/wasm", func(t *testing.T) {
		resp := fetchHead("/assets/rive-abc123.wasm")
		if got := resp.Header.Get("Content-Type"); got != "application/wasm" {
			t.Errorf("Content-Type = %q, 期望 application/wasm（错了会让流式编译退化）", got)
		}
		if got := resp.Header.Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
			t.Errorf("Cache-Control = %q, 期望长缓存 immutable", got)
		}
	})

	t.Run("riv 固定文件名必须 no-cache", func(t *testing.T) {
		resp := fetchHead("/rive/login-characters.riv")
		if got := resp.Header.Get("Content-Type"); got != "application/octet-stream" {
			t.Errorf("Content-Type = %q, 期望 application/octet-stream", got)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-cache" {
			t.Errorf("Cache-Control = %q, 期望 no-cache（换素材后不能让用户继续放旧动画）", got)
		}
	})

	t.Run("index.html 与 SPA 路由必须 no-cache", func(t *testing.T) {
		for _, path := range []string{"/index.html", "/login", "/"} {
			resp := fetchHead(path)
			if got := resp.Header.Get("Cache-Control"); got != "no-cache" {
				t.Errorf("GET %s Cache-Control = %q, 期望 no-cache（否则发版后旧 index.html 引用已删除的 chunk）", path, got)
			}
		}
	})

	t.Run("API 路径的响应头不能被动", func(t *testing.T) {
		resp := fetchHead("/api/definitely_not_exist")
		if got := resp.Header.Get("Cache-Control"); got != "" {
			t.Errorf("API 响应被加了 Cache-Control = %q，静态头规则越界了", got)
		}
	})
}
