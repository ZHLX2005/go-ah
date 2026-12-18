/**
 * 登录页 Rive 动效的统一 console 诊断出口。
 *
 * 为什么要有这个文件：「部分用户只能看到静态海报」这类反馈无法复现，
 * 唯一能带回现场信息的就是用户 console。此前各退化路径全是**静默**的
 * （reduced-motion 不吭声、加载失败只把画布摘掉），拿一份用户截图也看不出
 * 走到了哪条路。现在所有分支（按偏好停用 / 环境不支持 / chunk 失败 /
 * .riv·wasm 加载失败 / 重试 / 最终退化）都从这里输出一行，
 * 排查时按 `[auth-hero]` 过滤即可一眼定位退化原因。
 */

const PREFIX = '[auth-hero]'

type Level = 'info' | 'warn' | 'error'

export function heroDiag(level: Level, msg: string): void {
  const line = `${PREFIX} ${msg}`
  if (level === 'error') console.error(line)
  else if (level === 'warn') console.warn(line)
  else console.info(line)
}

/** 把任意抛出物压成一行可读文本（Error.message 优先，空则退到 String）。 */
export function heroDiagErrorText(err: unknown): string {
  if (err instanceof Error && err.message !== '') return err.message
  return String(err)
}

/** 诊断行的统一前缀，E2E 里靠它在 console 里断言诊断是否输出。 */
export const HERO_DIAG_PREFIX = PREFIX
