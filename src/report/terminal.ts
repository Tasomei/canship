/** 生成终端报告：先给结论和汇总，再按文件列出结果；--verbose 展开每条结果的说明和修复步骤。 */

import type { Finding, ScanResult, SkipReason } from '../types.js'
import { bold, dim, red, green, yellow, gray } from '../colors.js'
import { followupCommand } from './commands.js'
import { visibleWidth } from './columns.js'
import { fixExampleFor } from '../rules/examples.js'
import {
  categoryCounts, categoryOf, changeViewNotice, groupByFile, locationOf, manualSteps, plural, SEVERITIES, SKIP_LABEL, verdictOf,
} from './shared.js'

export interface RenderOptions {
  /** 报告标题使用的扫描根目录。 */
  root: string
  /** 是否展示疑似结果。 */
  showingLikely: boolean
  /** 隐藏的疑似结果数。 */
  hiddenLikely: number
  /** 基线抑制数量；非零时必须披露。 */
  baselineSuppressed?: number
  /** 不再匹配的基线条目数。 */
  baselineStale?: number
  /** 已到期、不再抑制结果的接受次数。 */
  baselineExpired?: number
  /** 应用的基线文件路径。 */
  baselinePath?: string | null
  /** 展开每条结果的摘录、说明、追踪、修复步骤和人工操作。 */
  verbose?: boolean
  /** 页眉显示的扫描器版本。 */
  version?: string
  /** 预期退出码；由调用方按完整结果计算。 */
  exitCode?: 0 | 1 | 2 | 3
  /** 文件输出失败等扫描之外的最终退出原因。 */
  exitReason?: string
  /** 输出宽度；默认取终端列数。 */
  width?: number
  /** 原命令的读取选项；不安全或已脱敏的参数不生成可复制命令。 */
  rerunArgs?: readonly string[] | null
}

/** 结果行的缩进：严重度 4 列、行号 4 列及间隔。 */
const DETAIL = ' '.repeat(12)

function widthOf(opts: RenderOptions): number {
  const columns = opts.width ?? (process.stdout.isTTY ? process.stdout.columns : undefined) ?? 96
  return Number.isFinite(columns) && columns > 0 ? Math.max(24, Math.min(120, Math.floor(columns))) : 96
}

/** 严重度只用红色与琥珀色区分，其余保持默认颜色。 */
function severityColor(severity: Finding['severity']): (s: string) => string {
  return severity === 'P0' ? red : severity === 'P1' ? yellow : (s: string) => s
}

/** 按项拼接，放不下时整项换行，不在项内截断。 */
function joinFitting(items: string[], separator: string, width: number): string[] {
  const lines: string[] = []
  let line = ''
  for (const item of items) {
    const next = line === '' ? item : `${line}${separator}${item}`
    if (line !== '' && visibleWidth(next) > width) {
      lines.push(line)
      line = item
    } else {
      line = next
    }
  }
  if (line !== '') lines.push(line)
  return lines
}

const pad = (s: string, n: number): string => s + ' '.repeat(Math.max(0, n - visibleWidth(s)))
const rpad = (s: string, n: number): string => ' '.repeat(Math.max(0, n - visibleWidth(s))) + s

export function renderReport(result: ScanResult, opts: RenderOptions): string {
  const width = widthOf(opts)
  const out: string[] = []
  const rule = (): void => { out.push(dim('─'.repeat(width))) }

  const heading = `${bold('canship')}${opts.version ? ` ${opts.version}` : ''}`
  const fullHeading = `${heading} ${dim('·')} ${opts.root}`
  out.push(...(visibleWidth(fullHeading) <= width ? [fullHeading] : [heading, opts.root]))
  out.push('─'.repeat(width))
  out.push('')

  const express = result.expressRoutes
  if (express) {
    out.push(...wrapText(`Express handlers resolved: ${express.resolved} of ${express.registrations} detected registrations.`, width).map(dim))
    if (express.unresolved > 0) {
      const notice = express.resolved === 0
        ? 'No Express handlers could be resolved. Route checks could not inspect those handlers.'
        : `${express.unresolved} Express ${plural(express.unresolved, 'registration')} could not be resolved. Route checks could not inspect those handlers.`
      out.push(...wrapText(notice, width).map(yellow))
    }
    out.push('')
  }

  const { findings } = result
  if (findings.length === 0) {
    out.push(...renderClean(result, opts, width))
    out.push(...renderNext(result, opts, width))
    return out.join('\n')
  }

  out.push(...renderVerdict(result, opts, width))
  out.push('')
  rule()
  out.push('')
  out.push(...renderSummary(findings, width))
  const steps = renderManualSteps(findings, width)
  if (steps.length > 0) out.push('', ...steps)
  out.push('')
  rule()
  out.push('')
  out.push(...wrapText(`${bold('Findings')}${dim('  grouped by file · most severe first')}`, width))
  out.push('')
  for (const group of groupByFile(findings)) {
    out.push(`${group.file ?? 'repository'}${dim(` — ${group.findings.length}`)}`)
    for (const f of group.findings) out.push(...renderFinding(f, width, opts.verbose === true))
    out.push('')
  }
  rule()

  const notes = [...renderIncomplete(result, width), ...renderIgnored(result), ...renderBaseline(opts)]
  if (!opts.showingLikely && opts.hiddenLikely > 0) {
    notes.push(dim(`${opts.hiddenLikely} lower-confidence ${plural(opts.hiddenLikely, 'finding')} hidden. Run with --all to see ${opts.hiddenLikely === 1 ? 'it' : 'them'}.`))
  }
  if (notes.length > 0) out.push(...wrapNotices(notes, result, opts, width), '')
  out.push(...renderNext(result, opts, width))
  return out.join('\n')
}

/** 结论与说明句按严重程度选择，变更视图仍以完整扫描的阻断数为准。 */
function renderVerdict(result: ScanResult, opts: RenderOptions, width: number): string[] {
  const { findings } = result
  const { blocking: visibleBlocking, minor, unsure } = verdictOf(findings)
  const blocking = result.changeView?.totalBlocking ?? visibleBlocking
  const rotations = manualSteps(findings).filter(step => /^Rotate\b/.test(step.text)).length
  const out: string[] = []
  let explanation: string
  if (blocking > 0) {
    out.push(`${red(bold(`${blocking} blocking ${plural(blocking, 'finding')}.`))} ${bold('Do not deploy yet.')}`)
    explanation = 'Every certain P0 or P1 result below needs a code change.' + (rotations > 0
      ? ` ${rotations} exposed ${plural(rotations, 'credential')} must also be rotated in ${rotations === 1 ? 'its provider' : 'their providers'}; a code change does not revoke ${rotations === 1 ? 'it' : 'them'}.`
      : '')
  } else if (minor > 0) {
    out.push(`${yellow(bold(`${minor} ${plural(minor, 'finding')} to fix.`))} ${bold('Nothing blocking.')}`)
    explanation = 'No certain P0 or P1 result was found; the findings below are lower severity.'
  } else {
    out.push(`${yellow(bold(`${unsure} ${plural(unsure, 'finding')} to review.`))}`)
    explanation = 'These are likely findings: the static evidence is not conclusive, so check each one.'
  }
  for (const line of wrapText(explanation, width)) out.push(dim(line))
  out.push('')
  const facts = [
    `${dim('findings')} ${findings.length} ${dim('shown')}${opts.hiddenLikely > 0 && !opts.showingLikely ? dim(`, ${opts.hiddenLikely} likely hidden (--all)`) : ''}`,
    `${dim('files scanned')} ${result.filesScanned}`,
    `${dim('scan status')} ${result.partial ? yellow('incomplete') : 'finished'}`,
    `${result.durationMs} ${dim('ms')}`,
  ]
  out.push(...joinFitting(facts, dim('  ·  '), width))
  if (result.changeView) for (const line of wrapText(changeViewNotice(result.changeView), width)) out.push(yellow(line))
  return width < 60 ? out.flatMap(line => wrapText(line, width)) : out
}

/** 类别 × 严重度计数，数字按严重度着色，空格显示短横线。 */
function renderSummary(findings: Finding[], width: number): string[] {
  const rows = categoryCounts(findings)
  if (width < 60) {
    const totals = SEVERITIES.map(severity => `${severity} ${findings.filter(finding => finding.severity === severity).length}`)
    return [bold('By category'), ...rows.flatMap(row => [row.category,
      ...joinFitting([...SEVERITIES.map(severity => `${severity} ${row.counts[severity]}`), `total ${row.total}`], ' · ', width - 2).map(line => '  ' + line)]),
      bold('all'), ...joinFitting([...totals, `total ${findings.length}`], ' · ', width - 2).map(line => '  ' + line)]
  }
  const out = [bold('By category'), dim(pad('', 22) + SEVERITIES.map(s => rpad(s, 5)).join('') + rpad('total', 8))]
  for (const row of rows) {
    out.push(pad(row.category, 22) + SEVERITIES.map(s => row.counts[s]
      ? severityColor(s)(rpad(String(row.counts[s]), 5)) : dim(rpad('–', 5))).join('') + rpad(String(row.total), 8))
  }
  const totals = SEVERITIES.map(s => findings.filter(f => f.severity === s).length)
  out.push(dim(pad('all', 22) + totals.map(n => rpad(String(n), 5)).join('') + rpad(String(findings.length), 8)))
  return out
}

/** 合并相同的人工操作；来源超过一处时只列首个并注明其余数量。 */
function renderManualSteps(findings: Finding[], width: number): string[] {
  const steps = manualSteps(findings)
  if (steps.length === 0) return []
  const out = [bold('Manual steps')]
  steps.forEach((step, i) => {
    wrapText(step.text, width - 5).forEach((line, j) => out.push(`${dim(j === 0 ? rpad(String(i + 1), 3) : '   ')}  ${line}`))
    const more = step.locations.length > 1 ? ` +${step.locations.length - 1}` : ''
    out.push(`     ${dim(`${step.locations[0]}${more}`)}`)
  })
  return out
}

const EVIDENCE_LABEL: Record<NonNullable<Finding['evidence']>[number]['kind'], string> = {
  operation: 'operation',
  import: 'imports',
  'admin-client': 'admin client',
  'auth-helper': 'auth helper',
}

function renderFinding(f: Finding, width: number, verbose: boolean): string[] {
  const out: string[] = []
  const lineLabel = f.line !== null ? String(f.line) : f.file ? 'file' : ''
  const detail = width < 60 ? '  ' : ' '.repeat(Math.max(DETAIL.length, 8 + lineLabel.length))
  const likely = f.confidence === 'likely' ? dim('  likely') : ''
  const title = wrapText(f.title, width - detail.length - (width >= 60 ? visibleWidth(likely) : 0))
  if (width < 60) {
    out.push(...wrapText(`  ${severityColor(f.severity)(f.severity)} · ${f.line ?? (f.file ? 'file' : 'repository')}${likely}`, width))
    out.push(...title.map(line => detail + (verbose ? bold(line) : line)))
  } else title.forEach((line, i) => out.push(i === 0
    // 整个文件的结果没有行号，行号列显示 file，避免看起来像缺失。
    ? `  ${severityColor(f.severity)(pad(f.severity, 4))}${dim(rpad(lineLabel, 4))}  ${verbose ? bold(line) : line}${i === title.length - 1 ? likely : ''}`
    : `${detail}${verbose ? bold(line) : line}${i === title.length - 1 ? likely : ''}`))
  if (!verbose) return out

  const text = (s: string, indent = detail): string[] => wrapText(s, width - indent.length).map(line => line === '' ? '' : `${indent}${line}`)
  out.push(`${detail}${dim(`${categoryOf(f.ruleId)} · ${f.ruleId}`)}`)
  if (f.excerpt) out.push('', `${detail}${gray(f.excerpt)}`)
  out.push('', ...text(f.why.join('\n\n')))
  if (f.evidence?.length) {
    // 追踪只说明静态关系，不证明运行时数据流。
    out.push('', ...text('trace (static relationships)'))
    f.evidence.forEach((step, i) => {
      const marker = i === 0 ? red('●') : i === f.evidence!.length - 1 ? dim('○') : dim('│')
      if (width < 60) out.push(`${detail}${marker} ${dim(EVIDENCE_LABEL[step.kind])}`, `${detail}${locationOf(step)}`)
      else out.push(`${detail}${marker} ${dim(pad(EVIDENCE_LABEL[step.kind], 14))}${locationOf(step)}`)
    })
    if (f.evidenceTruncated) out.push(...text('additional dependency steps omitted'))
  }
  if (f.fix.length > 0) {
    out.push('', `${detail}${dim('fix')}`)
    f.fix.forEach((step, i) => {
      wrapText(step, width - detail.length - 3).forEach((line, j) => out.push(`${detail}${j === 0 ? `${i + 1}. ` : '   '}${line}`))
    })
  }
  const example = fixExampleFor(f.ruleId)
  if (example) {
    out.push('', ...text(`Illustrative example: ${example.context}`))
    for (const [label, value] of [['Before', example.before], ['After', example.after]]) {
      // 示例代码保持原始缩进和逻辑行，避免窄窗口改变复制结果。
      out.push(`${detail}${dim(label + ':')}`, ...value!.split('\n').map(line => detail + line))
    }
    out.push(...text(`Adaptation required: ${example.limitation}`))
  }
  if (f.humanOnly?.length) {
    out.push('', `${detail}${yellow('by hand')}`)
    for (const step of f.humanOnly) {
      wrapText(step, width - detail.length - 2).forEach((line, j) => out.push(`${detail}${j === 0 ? dim('· ') : '  '}${line}`))
    }
  }
  out.push('')
  return out
}

/** 页尾列出下一步命令及退出码原因。 */
function renderNext(result: ScanResult, opts: RenderOptions, width: number): string[] {
  const out: string[] = []
  const args = opts.rerunArgs ?? []
  const command = (label: string, flags: string[]): string => `${dim(label)}${width < 60 ? '\n' : ' '}${followupCommand(args, flags)}`
  if (opts.rerunArgs === null) {
    out.push(dim('Re-run with the same target and options; command omitted to protect sensitive or unsafe arguments.'))
  } else if (result.filesScanned === 0) {
    out.push(dim('Check the target directory and exclusions, then scan again.'))
  } else {
    const commands: string[] = []
    if (opts.hiddenLikely > 0) commands.push(command('review likely', ['--all', '--verbose']))
    else if (result.findings.length > 0 && !opts.verbose) commands.push(command('details', ['--verbose']))
    if (result.partial) commands.push(command('retry', []))
    commands.push(command('report', ['--report', '--open']))
    if (result.findings.length > 0) commands.push(command('fix prompt', ['--fix-prompt']))
    if (result.findings.length === 0 && opts.hiddenLikely === 0) commands.push(`${dim('rules')}${width < 60 ? '\n' : ' '}npx canship --list-rules`)
    out.push(...(width < 60 ? commands.flatMap(line => line.split('\n')) : joinFitting(commands, '   ', width)))
  }
  if (opts.exitCode !== undefined) {
    const reason = {
      0: result.partial ? 'incomplete coverage accepted; no remaining findings' : 'no remaining findings',
      1: 'blocking findings present',
      2: 'findings present, none blocking',
      3: 'scan incomplete',
    }[opts.exitCode]
    out.push(...wrapText(`exit ${opts.exitCode} · ${opts.exitReason ?? reason}`, width).map(dim))
  }
  out.push('')
  return width < 60 ? out.flatMap(line => line.includes('npx canship') ? [line] : wrapText(line, width)) : out
}

/** 无论有无新结果，都显示基线抑制信息。 */
function renderBaseline(opts: RenderOptions): string[] {
  const suppressed = opts.baselineSuppressed ?? 0
  const stale = opts.baselineStale ?? 0
  const expired = opts.baselineExpired ?? 0
  const out: string[] = []
  if (suppressed > 0) {
    const where = opts.baselinePath ? ` (${opts.baselinePath})` : ''
    out.push(yellow(`${suppressed} ${plural(suppressed, 'finding')} hidden by the baseline${where}`))
    out.push(dim('These problems still exist. Re-run without --baseline to see them.'))
  }
  if (stale > 0) {
    // 不规则复数单独处理。
    out.push(dim(`${stale} baseline ${stale === 1 ? 'entry' : 'entries'} no longer ${stale === 1 ? 'matches' : 'match'} anything — inspect --baseline-review before --baseline-prune.`))
  }
  if (expired > 0) out.push(yellow(`${expired} baseline acceptances expired; expired records no longer suppress findings.`))
  return out
}

function renderClean(result: ScanResult, opts: RenderOptions, width: number): string[] {
  const out: string[] = []
  const facts = joinFitting([`${dim('files scanned')} ${result.filesScanned}`, `${dim('scan status')} ${result.partial ? yellow('incomplete') : 'finished'}`,
    `${result.durationMs} ${dim('ms')}`], dim('  ·  '), width)

  // 零文件扫描使用独立提示。
  if (result.filesScanned === 0) {
    out.push(yellow(bold('No files were scanned — nothing was checked.')))
    for (const line of wrapText('canship found no files it could read here, so none of its checks ran. This is not a clean result — it is an empty one.', width)) out.push(dim(line))
    out.push('')
    out.push(dim('Most likely one of:'))
    out.push(dim('  · this is not the directory you meant to scan'))
    out.push(dim('  · everything here is gitignored, or is build output canship skips'))
    out.push(dim('  · the project lives in a subdirectory — try: npx canship ./app'))
    // 全部文件被主动忽略时说明具体原因。
    if (result.ignored.length > 0) {
      out.push(dim('  · every file here was excluded by canship-ignore-file'))
    }
    const exclusions = renderIgnored(result)
    if (exclusions.length) out.push('', ...exclusions)
    out.push('')
    if (result.partial) out.push(...renderIncomplete(result, width), '')
    return wrapNotices(out, result, opts, width)
  }

  // 扫描未完成、存在隐藏或基线抑制时不得显示正常通过。
  if (result.partial) {
    out.push(yellow(bold(opts.hiddenLikely > 0
      ? `No certain findings — ${opts.hiddenLikely} lower-confidence ${plural(opts.hiddenLikely, 'finding')} hidden, and not everything was checked.`
      : 'No findings — but not everything was checked.')))
  } else if ((result.changeView?.hiddenFindings ?? 0) > 0) {
    out.push(yellow(bold('No visible findings in changed files — other findings still exist.')))
  } else if (opts.hiddenLikely > 0) {
    out.push(yellow(bold(`No certain findings — ${opts.hiddenLikely} lower-confidence ${plural(opts.hiddenLikely, 'finding')} hidden.`)))
  } else if ((opts.baselineSuppressed ?? 0) > 0) {
    const suppressed = opts.baselineSuppressed ?? 0
    out.push(yellow(bold(`No new findings — ${suppressed} ${plural(suppressed, 'finding')} accepted by the baseline.`)))
  } else {
    out.push(green(bold('No findings in enabled checks.')))
  }
  out.push(...facts)
  if (result.changeView) for (const line of wrapText(changeViewNotice(result.changeView), width)) out.push(yellow(line))
  out.push('')
  const baseline = renderBaseline(opts)
  if (baseline.length > 0) out.push(...baseline, '')

  // 明确静态检查的能力边界。
  if (result.ruleSelection === null) out.push(dim('All built-in rule groups enabled.'))
  out.push(dim('Static analysis only; runtime behaviour and business authorisation are not verified.'))
  // 结束语必须保留隐藏、忽略和筛选信息。
  if (opts.hiddenLikely > 0) {
    out.push(dim('This is not a finding-free result. Review the hidden items with --all.'))
  } else if (result.ignoredFindings.length > 0) {
    out.push(dim('This is not a finding-free result — some were silenced in the source. See below.'))
  } else {
    out.push(dim('No findings does not prove security.'))
  }
  const notes = [...renderIncomplete(result, width), ...renderIgnored(result)]
  if (opts.hiddenLikely > 0) {
    notes.push(dim(`${opts.hiddenLikely} lower-confidence ${plural(opts.hiddenLikely, 'finding')} hidden. Run with --all to see ${opts.hiddenLikely === 1 ? 'it' : 'them'}.`))
  }
  if (notes.length > 0) out.push('', ...notes)
  out.push('')
  out.push(dim('─'.repeat(width)))
  return wrapNotices(out, result, opts, width)
}

/** 列出主动排除的文件，这些排除不影响完整性。 */
function renderIgnored(result: ScanResult): string[] {
  const out: string[] = []
  if (result.exclusions?.requested.length) {
    out.push(dim(`Path exclusions in force: ${result.exclusions.requested.join(', ')}`))
    out.push(dim(`${result.exclusions.matched.length} exclusion paths matched; matching subtrees and environment history were not checked.`))
  }
  if (result.ignored.length > 0) {
    const shown = result.ignored.slice(0, 3).join(', ')
    const more = result.ignored.length > 3 ? `, and ${result.ignored.length - 3} more` : ''
    out.push(dim(`${result.ignored.length} ${plural(result.ignored.length, 'file')} excluded by canship-ignore-file: ${shown}${more}`))
  }
  // 披露被排除的规则范围。
  if (result.ruleSelection !== null) {
    const { only, skip, removed } = result.ruleSelection
    const which = only.length > 0 ? `only ${only.join(', ')}` : `everything except ${skip.join(', ')}`
    const cost = removed > 0 ? `, hiding ${removed} ${plural(removed, 'finding')}` : ''
    out.push(dim(`Rule selection in force: ${which}${cost}`))
  }
  // 逐条列出忽略标记对应的位置及规则。
  if (result.ignoredFindings.length > 0) {
    const n = result.ignoredFindings.length
    const shown = result.ignoredFindings.slice(0, 3).map((f) => `${f.file}:${f.line} (${f.ruleId})`).join(', ')
    const more = n > 3 ? `, and ${n - 3} more` : ''
    out.push(dim(`${n} ${plural(n, 'finding')} silenced by canship-ignore-next-line: ${shown}${more}`))
  }
  // 披露工具默认排除的第三方目录数量。
  if (result.vendored > 0) {
    out.push(dim(`${result.vendored} ${plural(result.vendored, 'file')} skipped inside dependency directories (node_modules, vendor, Pods, .yarn, .pnpm-store)`))
  }
  return out
}

/** 列出未完成的检查和跳过原因。 */
function renderIncomplete(result: ScanResult, width: number): string[] {
  if (!result.partial) return []
  const out: string[] = [yellow(bold('Not everything was checked'))]
  const item = (text: string): void => {
    wrapText(text, width - 4).forEach((line, i) => out.push(`${i === 0 ? dim('  · ') : '    '}${line}`))
  }

  // 零工作区文件仍可能存在历史扫描结果。
  if (result.filesScanned === 0) item('no files could be read at this path, so every file-based check was skipped')
  for (const err of result.errors.slice(0, 5)) {
    const where = err.file ? ` on ${err.file}` : ''
    // 区分规则异常与规则达到资源上限。
    const verb = err.kind === 'incomplete' ? 'did not finish' : 'failed'
    item(`the ${err.ruleId} check ${verb}${width < 60 ? '' : where} — ${err.message}`)
    if (width < 60 && err.file) out.push(`    ${err.file}`)
  }
  if (result.errors.length > 5) out.push(dim(`  · and ${result.errors.length - 5} more`))

  const byReason = new Map<SkipReason, string[]>()
  for (const skip of result.skipped) {
    const list = byReason.get(skip.reason) ?? []
    list.push(skip.path)
    byReason.set(skip.reason, list)
  }
  for (const [reason, paths] of byReason) {
    const { noun, because } = SKIP_LABEL[reason]
    const shown = paths.slice(0, 3).join(', ')
    const more = paths.length > 3 ? `, and ${paths.length - 3} more` : ''
    if (width < 60) {
      item(`${paths.length} ${plural(paths.length, noun)} ${because}:`)
      out.push(...paths.slice(0, 3).map(path => `    ${path}`))
      if (paths.length > 3) item(`and ${paths.length - 3} more`)
    } else item(`${paths.length} ${plural(paths.length, noun)} ${because}: ${shown}${more}`)
  }
  out.push(dim('Anything could be in what was skipped. Re-run once it is readable.'))
  return out
}

/** 提示可换行，路径和可复制命令保持完整逻辑行。 */
function wrapNotices(lines: string[], result: ScanResult, opts: RenderOptions, width: number): string[] {
  if (width >= 60) return lines
  const literals = ['npx canship', opts.baselinePath, ...result.ignored, ...result.ignoredFindings.map(finding => finding.file),
    ...result.skipped.map(skip => skip.path), ...result.errors.map(error => error.file), ...(result.exclusions?.requested ?? [])]
    .filter((value): value is string => typeof value === 'string' && value.length > 0)
  return lines.flatMap(line => literals.some(value => line.includes(value)) ? [line] : wrapText(line, width))
}

/** 按宽度换行，保留显式段落分隔；超长单词单独成行。 */
function wrapText(text: string, width: number): string[] {
  const out: string[] = []
  for (const paragraph of text.split('\n')) {
    if (paragraph.trim() === '') {
      out.push('')
      continue
    }
    let line = ''
    for (const word of paragraph.split(/\s+/)) {
      if (line === '') {
        line = word
      } else if (visibleWidth(`${line} ${word}`) <= width) {
        line += ` ${word}`
      } else {
        out.push(line)
        line = word
      }
    }
    if (line) out.push(line)
  }
  return out
}
