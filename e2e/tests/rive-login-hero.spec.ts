// 登录页 Rive 动效三场景隔离实测（第 6 轮：部分用户只见静态图）。
//
// 覆盖任务书要求的三个场景：
//   a) 默认环境：动效正常播放，登录链（填账密 → /api/login → 跳转）不破；
//   b) 注入加载失败：瞬时 .riv 失败被自动重试救回；持续 wasm 失败退化为
//      静态海报且 console 有 `[auth-hero]` 诊断（含重试标记）；
//   c) emulate reduced-motion：静态海报（现状语义不变），console 有说明，
//      chunk 压根不请求，登录链仍通。
//
// 服务前置条件（不在本文件拉起）：
//   - auth-hub 监听 IDP_BASE_URL（默认 http://127.0.0.1:18080），
//     且 IDP_WEB_DIST 指向前端构建产物（Go 直托管路，正是要测的部署方式）；
//   - 管理员账号 E2E_USERNAME / E2E_PASSWORD（默认 test / 由环境注入）。
//
// 历史坑（勿回退）：Rive 运行时会在 canvas 子树注入隐形 <input type=text>，
// 按「文档顺序第一个 text 框」选择器会填错对象。这里一律用内容属性定位：
// 账号框 autocomplete=username、密码框 type=password。
import { expect, test, type Page } from '@playwright/test'

const IDP_BASE = process.env.IDP_BASE_URL ?? 'http://127.0.0.1:18080'
const USERNAME = process.env.E2E_USERNAME ?? 'test'
const PASSWORD = process.env.E2E_PASSWORD ?? ''

const READY_TIMEOUT = 20_000

type HeroConsole = {
  authHero: string[]
  pageErrors: string[]
}

/** 收集 console 里的 [auth-hero] 诊断与全部 pageerror，供各场景断言。 */
function collectDiagnostics(page: Page): HeroConsole {
  const out: HeroConsole = { authHero: [], pageErrors: [] }
  page.on('console', (m) => {
    const text = m.text()
    if (text.includes('[auth-hero]')) out.authHero.push(`${m.type()}: ${text}`)
  })
  page.on('pageerror', (e) => out.pageErrors.push(String(e)))
  return out
}

async function fillAndSubmit(page: Page, password: string) {
  await page.fill('input[autocomplete="username"]', USERNAME)
  await page.fill('input[type="password"]', password)
  await page.click('button[type=submit]')
}

test.describe('登录页 Rive 动效', () => {
  test.skip(!PASSWORD, 'E2E_PASSWORD 未设置（管理员口令由环境注入）')

  test('a) 默认环境：动效播放、零 pageerror、登录链完整', async ({ page }) => {
    const diag = collectDiagnostics(page)

    await page.goto(`${IDP_BASE}/login`, { waitUntil: 'domcontentloaded' })

    // 空闲加载（idle ≤2.5s）+ chunk + wasm(2.4MB) + .riv(900KB) 后画布就绪
    await page.waitForSelector('.auth-hero__stage--ready', { timeout: READY_TIMEOUT })
    const box = await page.locator('.auth-hero__canvas').boundingBox()
    expect(box?.width ?? 0, '画布应有非零渲染尺寸').toBeGreaterThan(0)

    // 登录链：POST /api/login 200 → 整页跳转离开 /login
    const loginRespPromise = page.waitForResponse(
      (r) => r.url().includes('/api/login') && r.request().method() === 'POST',
    )
    await fillAndSubmit(page, PASSWORD)
    const loginResp = await loginRespPromise
    expect(loginResp.status(), '/api/login 应返回 200').toBe(200)
    await page.waitForURL((u) => !u.pathname.includes('/login'), { timeout: 15_000 })

    expect(diag.pageErrors, `非预期 pageerror: ${diag.pageErrors.join(' | ')}`).toEqual([])
    expect(
      diag.authHero,
      `默认场景不应出现任何 [auth-hero] 诊断: ${diag.authHero.join(' | ')}`,
    ).toEqual([])
  })

  test('b1) 瞬时 .riv 失败：自动重试一次后恢复动画', async ({ page }) => {
    const diag = collectDiagnostics(page)

    let rivRequests = 0
    await page.route('**/rive/login-characters.riv', async (route) => {
      rivRequests++
      if (rivRequests === 1) return route.abort('connectionfailed')
      return route.continue()
    })

    await page.goto(`${IDP_BASE}/login`, { waitUntil: 'domcontentloaded' })

    // 第一次失败 → console 警告 + 1.8s 后重试 → 第二次放行 → 动画照常就绪
    await page.waitForSelector('.auth-hero__stage--ready', { timeout: READY_TIMEOUT })
    expect(rivRequests, '重试应发起第二次 .riv 请求').toBeGreaterThanOrEqual(2)
    expect(
      diag.authHero.some((m) => m.includes('自动重试')),
      `应有自动重试诊断: ${diag.authHero.join(' | ')}`,
    ).toBeTruthy()
    expect(diag.pageErrors, `非预期 pageerror: ${diag.pageErrors.join(' | ')}`).toEqual([])
  })

  test('b2) 持续 wasm 失败：重试仍败 → 退静态海报 + 明确诊断', async ({ page }) => {
    const diag = collectDiagnostics(page)

    await page.route('**/*.wasm', (route) => route.abort('connectionfailed'))
    await page.goto(`${IDP_BASE}/login`, { waitUntil: 'domcontentloaded' })

    // 等最终退化诊断（两次尝试都失败后才会打出 error 行）。
    // 不能用 waitForSelector(detached) 判断"画布退场"：stage 在 idle 加载
    // （最长 2.5s）之前根本不存在，detached 条件会瞬间空过。
    await expect
      .poll(
        () => diag.authHero.some((m) => m.startsWith('error:') && m.includes('退化为静态海报')),
        { timeout: READY_TIMEOUT, message: '应有最终退化诊断' },
      )
      .toBeTruthy()

    expect(
      diag.authHero.some((m) => m.startsWith('warning:') && m.includes('自动重试')),
      `应有首次失败+自动重试诊断: ${diag.authHero.join(' | ')}`,
    ).toBeTruthy()
    await expect(page.locator('.auth-hero__stage')).toHaveCount(0)
    await expect(page.locator('.auth-hero__poster')).toBeVisible()

    // 注入的失败允许 runtime 内部抛出的加载类异常，但不允许别的崩溃
    const unrelated = diag.pageErrors.filter(
      (e) => !/rive|wasm|fetch|load/i.test(e),
    )
    expect(unrelated, `非预期 pageerror: ${unrelated.join(' | ')}`).toEqual([])
  })

  test('c) reduced-motion：静态海报、不加载 runtime、登录链仍通', async ({ page }) => {
    const diag = collectDiagnostics(page)
    let chunkRequests = 0
    page.on('request', (r) => {
      if (r.url().includes('RiveLoginStage')) chunkRequests++
    })

    await page.emulateMedia({ reducedMotion: 'reduce' })
    await page.goto(`${IDP_BASE}/login`, { waitUntil: 'domcontentloaded' })

    // 越过 idle 加载窗口（requestIdleCallback timeout 2.5s + 余量），舞台不应出现
    await page.waitForTimeout(5_000)
    await expect(page.locator('.auth-hero__stage')).toHaveCount(0)
    await expect(page.locator('.auth-hero__poster')).toBeVisible()
    expect(chunkRequests, 'reduced-motion 下不应请求动效 chunk').toBe(0)
    expect(
      diag.authHero.some((m) => m.includes('prefers-reduced-motion')),
      `应有偏好停用说明: ${diag.authHero.join(' | ')}`,
    ).toBeTruthy()

    // 语义不变：动效停了，登录功能一寸都不能少
    const loginRespPromise = page.waitForResponse(
      (r) => r.url().includes('/api/login') && r.request().method() === 'POST',
    )
    await fillAndSubmit(page, PASSWORD)
    const loginResp = await loginRespPromise
    expect(loginResp.status()).toBe(200)
    await page.waitForURL((u) => !u.pathname.includes('/login'), { timeout: 15_000 })

    expect(diag.pageErrors, `非预期 pageerror: ${diag.pageErrors.join(' | ')}`).toEqual([])
  })
})
