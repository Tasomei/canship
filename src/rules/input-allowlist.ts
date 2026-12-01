/** 识别同一处理函数内、失败即退出的固定字符串白名单。 */
import { delimiterPairs, functionBodies } from './apiauth.js'
import { namePattern } from './bindings.js'
import { registrationContext } from './registration-context.js'
import { MAX_EXPRESSION, type InputFlow } from './request-input.js'

const IDENTIFIER = /^[A-Za-z_$][\w$]*$/
const SAFE_TOKEN = String.raw`(?:'[A-Za-z0-9_][A-Za-z0-9_.-]*'|"[A-Za-z0-9_][A-Za-z0-9_.-]*")`
const LIST = String.raw`\[\s*${SAFE_TOKEN}(?:\s*,\s*${SAFE_TOKEN})*\s*,?\s*\]`
const INCLUDES = new RegExp(String.raw`^\s*!\s*${LIST}\s*\.\s*includes\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*$`)
const HAS = /^\s*!\s*([A-Za-z_$][\w$]*)\s*\.\s*has\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*$/
const LITERAL_SET = new RegExp(String.raw`^new\s+Set\s*\(\s*${LIST}\s*\)$`)

function constantInitializer(name: string, at: number, flow: InputFlow, source: string) {
  if (!IDENTIFIER.test(name)) return undefined
  const [assignment, alternative] = flow.assignmentsFor(name, at)
  return assignment?.declaration && !alternative && !assignment.append && !assignment.iterate && !assignment.indirect &&
    assignment.pattern === name && /\bconst\s+$/.test(source.slice(Math.max(0, assignment.at - 64), assignment.at))
    ? assignment : undefined
}

/** 拒绝区块只接受直接退出，或先通过常见响应对象写固定拒绝状态再退出。 */
function rejects(code: string, pairs: Map<number, number>, start: number, end: number): boolean {
  const block = code.slice(start, end)
  if (/^\s*return\s*;?\s*$/.test(block)) return true
  const response = /^\s*(?:res|response)\s*\.\s*status\s*\(\s*4\d\d\s*\)\s*\.\s*(?:json|send|end)\s*\(/.exec(block)
  const close = response && pairs.get(start + response[0].length - 1)
  return typeof close === 'number' && /^\s*(?:;|\n)\s*return\s*;?\s*$/.test(code.slice(close + 1, end))
}

/** 仅接受固定目录或固定命令之后的一段变量；保留其他动态拼接的告警。 */
export function usesAllowedToken(expr: string, at: number, flow: InputFlow, source: string, code: string,
  body: { start: number; end: number }, kind: 'path' | 'command'): boolean {
  const initializer = constantInitializer(expr.trim(), at, flow, source)
  const operands = flow.operandsOf(initializer?.expr ?? expr, initializer?.exprAt ?? at)
  const [prefix, input] = operands
  if (operands.length !== 2 || !prefix || !input) return false
  const rawPrefix = source.slice(prefix.at, prefix.at + prefix.text.length).trim()
  const fixedPrefix = kind === 'path'
    ? /^(['"])(?:\/[A-Za-z0-9_][A-Za-z0-9_.-]*)+\/\1$/
    : /^(['"])[A-Za-z0-9_./-]+(?: [A-Za-z0-9_./-]+)* \1$/
  let value = input.text.trim()
  let readAt = input.at
  if (!fixedPrefix.test(rawPrefix) || !IDENTIFIER.test(value)) return false
  if (flow.limited || body.end - body.start > MAX_EXPRESSION) return false
  const bodyStart = body.start + 1
  const bodyCode = code.slice(bodyStart, body.end)
  if (code[body.start] !== '{' || !/\bif\s*\(/.test(bodyCode)) return false
  // 构建函数局部控制范围，避免从已结束的分支、循环或内部函数借用校验证据。
  const pairs = delimiterPairs(bodyCode)
  const context = registrationContext(bodyCode, pairs, functionBodies(bodyCode, pairs))
  if (context.limited) return false
  const guards = [...bodyCode.matchAll(/\bif\s*\(/g)]
  for (let depth = 0; depth < 8; depth++) {
    const read = readAt - bodyStart
    const reaching = constantInitializer(value, readAt, flow, source)
    if (!reaching) return false
    for (const guard of guards) {
      if (guard.index >= read) break
      const open = guard.index + guard[0].length - 1
      const close = pairs.get(open)
      if (close === undefined || close >= read || !context.covers(guard.index, read)) continue
      const condition = source.slice(bodyStart + open + 1, bodyStart + close)
      const includes = INCLUDES.exec(condition)
      const has = includes ? null : HAS.exec(condition)
      if (value !== (includes?.[1] ?? has?.[2])) continue
      const blockOpen = close + 1 + (bodyCode.slice(close + 1, read).match(/^\s*/)?.[0].length ?? 0)
      const blockEnd = bodyCode[blockOpen] === '{' ? pairs.get(blockOpen) : undefined
      if (blockEnd === undefined || blockEnd >= read || !rejects(bodyCode, pairs, blockOpen + 1, blockEnd)) continue
      const checked = constantInitializer(value, bodyStart + guard.index, flow, source)
      if (checked?.exprAt !== reaching.exprAt) continue
      if (has) {
        // Set 必须是该函数内的常量，且没有第二处使用可修改它或让它逸出。
        const name = has[1]!
        const set = constantInitializer(name, bodyStart + guard.index, flow, source)
        const setSource = set && source.slice(set.exprAt, set.exprAt + set.expr.length).trim()
        const uses = new RegExp(`(?<![\\w$])${namePattern([name])}(?![\\w$])`, 'g')
        if (!set || set.at < bodyStart || !setSource || !LITERAL_SET.test(setSource) || [...bodyCode.matchAll(uses)].length !== 2) continue
        if (/\bSet\b/.test(code.replace(/\bnew\s+Set\s*\(/g, '('))) continue
      }
      return true
    }
    if (!IDENTIFIER.test(reaching.expr.trim())) return false
    value = reaching.expr.trim()
    readAt = reaching.exprAt
  }
  return false
}
