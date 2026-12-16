import { useCallback, useEffect, useRef, useState } from 'react'
import {
  Alignment,
  Fit,
  Layout,
  RuntimeLoader,
  useRive,
  useViewModel,
  useViewModelInstance,
  useViewModelInstanceBoolean,
  useViewModelInstanceString,
} from '@rive-app/react-canvas'
// wasm 走 Vite 的 ?url：产物里带内容 hash、跟着 package 版本走，
// 不需要把一个 2.4MB 的二进制再往仓库里存一份。
import riveWasmUrl from '@rive-app/canvas/rive.wasm?url'
import type { HeroMood } from './RiveLoginHero'

/**
 * Rive 画布本体。只有 RiveLoginHero 判定"可以播放动效"（不是
 * prefers-reduced-motion，且浏览器已经空闲）之后，这个模块才会被下载。
 *
 * 裁切：素材 public/rive/login-characters.riv 的 artboard 是 1208x868，本身是一整屏
 * 参考实现（左边四个角色 + 右边一张样式卡片）。这里只要角色，所以把整块画布
 * 放大后放进固定窗口裁掉右半边。三个百分比参数的推导见 app.css 的
 * .auth-hero__stage 注释 —— 改裁切范围时三处必须一起改。
 */

/** runtime 的 wasm 与 js 必须同版本，两者都来自 node_modules/@rive-app/canvas。 */
RuntimeLoader.setWasmUrl(riveWasmUrl)
// null = 关掉备用 CDN。留着它等于在内网离线时多一次必然失败的跨域请求和一段
// 控制台噪音，且"离线可用"这件事就变成"大概率可用"。
RuntimeLoader.setWasmFallbackUrl(null)

const RIV_SRC = '/rive/login-characters.riv'
const ARTBOARD = 'LoginCharacters'
const STATE_MACHINE = 'Login State Machine'

/**
 * Rive 运行时会在 `<canvas>` 子树里注入一个**隐形的 `<input type="text">`**
 * （实测 rect ≈ 974x1），给它自己的文本 / IME 用。我们这块画板的文字全是
 * 展示用的，没有需要输入的内容，也不需要 IME，所以它没有任何正面作用 ——
 * 但它会把表单顶掉：
 *
 *   `document.querySelector('input[type=text]')`、Playwright 的
 *   `fill('input[type=text]')`，以及部分浏览器的自动填充 / 密码管理器，都是
 *   按**文档顺序取第一个匹配**。这个隐形框在登录表单之前，于是真实账号框永远
 *   收不到值，`onSubmit` 走 `if (!username.trim()) return`，一个 /api/login
 *   都不发 —— E2E 登录链就是这么全红的。
 *
 * 运行时不保证「只注入一次」，所以不能只删一遍：先清一次，再用
 * MutationObserver 盯住舞台子树，把后续冒出来的同类节点一并移除。
 * observer 在组件卸载时（ref 回调收到 null）断开，不留悬挂的监听。
 */
const RUNTIME_INPUTS = 'input, textarea'

function stripRuntimeInputs(root: Element) {
  root.querySelectorAll(RUNTIME_INPUTS).forEach((el) => el.remove())
}

export default function RiveLoginStage({ mood }: { mood: HeroMood }) {
  const [ready, setReady] = useState(false)
  const [failed, setFailed] = useState(false)
  const inputObserver = useRef<MutationObserver | null>(null)

  // 用 ref 回调而不是 useEffect：节点挂上就观察、卸下（含退回海报时整块被移除）
  // 就断开，生命周期与 DOM 本身一致，不需要额外依赖数组去追 failed / ready。
  const attachStage = useCallback((node: HTMLDivElement | null) => {
    inputObserver.current?.disconnect()
    inputObserver.current = null
    if (!node) return

    stripRuntimeInputs(node)
    const observer = new MutationObserver((records) => {
      for (const record of records) {
        record.addedNodes.forEach((added) => {
          if (!(added instanceof Element)) return
          if (added.matches(RUNTIME_INPUTS)) added.remove()
          else stripRuntimeInputs(added)
        })
      }
    })
    observer.observe(node, { childList: true, subtree: true })
    inputObserver.current = observer
  }, [])

  const { rive, RiveComponent } = useRive({
    src: RIV_SRC,
    artboard: ARTBOARD,
    stateMachine: STATE_MACHINE,
    autoplay: true,
    // 画布宽高比 == 画板宽高比（见 app.css），contain 正好铺满、不留边。
    layout: new Layout({ fit: Fit.Contain, alignment: Alignment.Center }),
    onLoad: () => setReady(true),
    onLoadError: () => setFailed(true),
  })

  // 视图模型实例必须**显式绑定**：这个 .riv 的状态机没有在文件里绑定默认实例，
  // 所以 rive.viewModelInstance 在 onLoad 之后一直是 null（读、写都是空操作，
  // 而且不报错 —— 这是这里最容易踩的坑：角色看起来正常播放，但永远停 idle）。
  // 两步：先从 Rive 实例取 ViewModel（LoginForm），再把它的默认实例绑回去。
  // 注意 useViewModelInstance 的第一个参数是 ViewModel 而不是 Rive 实例 ——
  // 传错不会报错，只是解析不出实例，最后又回到"永远 idle"。
  const viewModel = useViewModel(rive)
  const viewModelInstance = useViewModelInstance(viewModel, { rive })

  // 视图模型属性：属性名取自 .riv 的 LoginForm（email / password / emailFocused / ...）。
  const emailFocused = useViewModelInstanceBoolean('emailFocused', viewModelInstance)
  const passwordFocused = useViewModelInstanceBoolean('passwordFocused', viewModelInstance)
  const email = useViewModelInstanceString('email', viewModelInstance)
  const password = useViewModelInstanceString('password', viewModelInstance)

  // 只传「有没有内容」+ 聚焦状态，**不把真实口令写进画布**：
  // 角色的条件只区分空/非空，没有理由让运行时持有一份口令副本。
  const emailValue = mood.emailFilled ? 'x' : ''
  const passwordValue = mood.passwordFilled ? 'x' : ''

  // 依赖里放 viewModelInstance 而不是 ready：实例可用之前 setValue 是静默空操作，
  // 必须在实例真正绑定时补推一次当前状态，否则角色会停在 idle 直到下一次输入。
  useEffect(() => {
    if (!viewModelInstance) return
    emailFocused.setValue(mood.emailFocused)
    passwordFocused.setValue(mood.passwordFocused)
    email.setValue(emailValue)
    password.setValue(passwordValue)
  }, [viewModelInstance, mood.emailFocused, mood.passwordFocused, emailValue, passwordValue])

  if (failed) return null

  return (
    <div ref={attachStage} className={'auth-hero__stage' + (ready ? ' auth-hero__stage--ready' : '')}>
      <RiveComponent className="auth-hero__canvas" />
    </div>
  )
}