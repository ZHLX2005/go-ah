import { lazy, Suspense, useEffect, useState } from 'react'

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
 * 3. **可降级**。`prefers-reduced-motion: reduce` 时根本不加载 runtime；JS 出错
 *    （onLoadError）时退回海报。动效是纯装饰，画框 aria-hidden，读屏用户不会因为
 *    它多听到任何内容。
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

/** 含 runtime 的那块单独成 chunk，只有确实要播放时才被取下来。 */
const RiveLoginStage = lazy(() => import('./RiveLoginStage'))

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
    if (prefersReducedMotion()) return
    return whenIdle(() => setLive(true))
  }, [])

  return (
    <div className="auth-hero">
      {/* 装饰性插画：语义信息全在右边的表单里，画框对辅助技术隐藏。 */}
      <div className="auth-hero__frame" aria-hidden="true">
        <img className="auth-hero__poster" src={POSTER_SRC} alt="" width={600} height={480} />
        {live && (
          <Suspense fallback={null}>
            <RiveLoginStage mood={mood} />
          </Suspense>
        )}
      </div>
      <p className="auth-hero__caption">角色会跟随光标，并响应你正在填写的字段</p>
    </div>
  )
}