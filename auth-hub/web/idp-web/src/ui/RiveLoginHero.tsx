import { Component, lazy, Suspense, useEffect, useState } from 'react'
import type { ComponentType, ErrorInfo, ReactNode } from 'react'
import { heroDiag, heroDiagErrorText } from './authHeroDiag'

/**
 * 登录页左侧的 Rive 角色动效（素材见 public/rive/login-characters.riv）。
 *
 * 这一层刻意是**轻**的：只有一张 38KB 静态海报和一句说明，Rive 运行时
 * （@rive-app/canvas + 2.4MB wasm）在 RiveLoginStage.tsx 里，由下面的
 * lazy() 单独成 chunk。登录页是 OIDC 流程里唯一需要用户输入凭据的一屏，
 * 首屏不能被动效拖慢 —— 所以顺序是：海报立即出现 → 浏览器空闲时才去取 runtime。
 *
 * 三条约束决定了这里的写法：
 *
 * 1. **不依赖任何 CDN**。runtime 默认从 unpkg（备用 jsdelivr）取 rive.wasm，
 *    而本平台要能在内网/离线环境登录 —— app.css 开头那条"不依赖任何 CDN"
 *    同样管到这里，见 RiveLoginStage.tsx 里的 setWasmUrl / setWasmFallbackUrl。
 *
 * 2. **不阻塞表单**。canvas 只在空闲时挂载，海报与画布尺寸一致，视觉上不跳。
 *
 * 3. **可降级、可诊断**。`prefers-reduced-motion: reduce` 时根本不加载 runtime
 *    （刻意设计，语义不变，但会在 console 说明原因）；chunk / wasm / .riv 任一环
 *    失败都会先自动重试一次，重试仍失败才退回海报 —— 并且**每条退化路径都在
 *    console 留下一行 `[auth-hero]` 诊断**（见 authHeroDiag.ts）。
 *    「部分用户只见静态图」这类无法复现的反馈，从此靠用户 console 就能定位。
 *    动效是纯装饰，画框 aria-hidden，读屏用户不会因为它多听到任何内容。
 */

/** 角色能感知的表单状态（对应 .riv 里 LoginForm 视图模型的属性）。 */
export interface HeroMood {
  emailFocused: boolean
  passwordFocused: boolean
  /** 非空即可，角色的条件只判断"有没有内容"，不读具体字符。 */
  emailFilled: boolean
  passwordFilled: boolean
}

const POSTER_SRC = '/rive/login-characters-idle.png'

type StageComponent = ComponentType<{ mood: HeroMood }>

/**
 * 含 runtime 的那块单独成 chunk，只有确实要播放时才被取下来。
 *
 * chunk 加载失败要在 lazy 工厂里**就地重试一次**：线上最典型的失败是
 * 「发版窗口期，用户手里还是旧 index.html，它引用的旧 chunk 已被清理」。
 * React 的 lazy 会把工厂的 rejection 永久缓存，重挂载同一个 lazy 组件
 * 并不会重新执行 import —— 所以重试必须换一个 URL（加 `rive-retry` 参数）
 * 绕开模块缓存。换 URL 失败（连重试都 404/断网）时错误继续上抛，
 * 由下面的 StageChunkBoundary 兜底成静态海报。
 */
function loadStageChunk(): Promise<{ default: StageComponent }> {
  return import('./RiveLoginStage').catch((err: unknown) => {
    heroDiag('warn', `动效 chunk 加载失败，自动重试一次：${heroDiagErrorText(err)}`)
    const retryUrl = bustChunkUrl(err)
    if (retryUrl == null) throw err
    return import(/* @vite-ignore */ retryUrl) as Promise<{ default: StageComponent }>
  })
}

const RiveLoginStage = lazy(loadStageChunk)

/**
 * 从「动态导入失败」的报错里抠出 chunk URL，加一个一次性参数让浏览器
 * 重新发起请求。拿不到 URL（开发模式报错格式不同、或不是导入类错误）
 * 就返回 null，放弃重试。
 */
function bustChunkUrl(err: unknown): string | null {
  const text = err instanceof Error ? `${err.message}\n${err.stack ?? ''}` : String(err)
  const match = text.match(/https?:\/\/[^\s'"()]+\.js(?:\?[^\s'"()]*)?/)
  if (!match) return null
  const sep = match[0].includes('?') ? '&' : '?'
  return `${match[0]}${sep}rive-retry=${Date.now()}`
}

/**
 * chunk 两次都加载失败时的兜底边界：留下诊断、渲染 null（海报就在画布
 * 位置底下，视觉上自然退化），**绝不让错误上抛** —— 否则 React 会把整棵
 * 应用树卸掉，登录页直接白屏，比"只见静态图"严重得多。
 */
class StageChunkBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state: { failed: boolean } = { failed: false }

  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true }
  }

  componentDidCatch(err: Error, info: ErrorInfo): void {
    heroDiag(
      'error',
      `动效 chunk 重试后仍加载失败，已退化为静态海报：${heroDiagErrorText(err)}；` +
        `组件栈：${info.componentStack?.split('\n')[1]?.trim() ?? 'unknown'}`,
    )
  }

  render(): ReactNode {
    if (this.state.failed) return null
    return this.props.children
  }
}

function prefersReducedMotion(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches
  )
}

/** requestIdleCallback 在 Safari 上缺席，退化成 200ms 后再加载。 */
function whenIdle(fn: () => void): () => void {
  const w = window as Window & {
    requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number
    cancelIdleCallback?: (handle: number) => void
  }
  if (typeof w.requestIdleCallback === 'function') {
    const id = w.requestIdleCallback(fn, { timeout: 2500 })
    return () => w.cancelIdleCallback?.(id)
  }
  const id = window.setTimeout(fn, 200)
  return () => window.clearTimeout(id)
}

export default function RiveLoginHero({ mood }: { mood: HeroMood }) {
  const [live, setLive] = useState(false)

  useEffect(() => {
    if (prefersReducedMotion()) {
      heroDiag('info', 'prefers-reduced-motion: reduce —— 按无障碍偏好停用动效，仅显示静态海报')
      return
    }
    if (typeof WebAssembly === 'undefined') {
      // 内核太老（Chromium < 57 一代）连 wasm 都没有，取了也必然失败，
      // 直接保持静态海报并说明原因。
      heroDiag('warn', '当前环境不支持 WebAssembly，动效不可用，保持静态海报')
      return
    }
    return whenIdle(() => setLive(true))
  }, [])

  return (
    <div className="auth-hero">
      {/* 装饰性插画：语义信息全在右边的表单里，画框对辅助技术隐藏。 */}
      <div className="auth-hero__frame" aria-hidden="true">
        <img className="auth-hero__poster" src={POSTER_SRC} alt="" width={600} height={480} />
        {live && (
          <StageChunkBoundary>
            <Suspense fallback={null}>
              <RiveLoginStage mood={mood} />
            </Suspense>
          </StageChunkBoundary>
        )}
      </div>
      <p className="auth-hero__caption">角色会跟随光标，并响应你正在填写的字段</p>
    </div>
  )
}
