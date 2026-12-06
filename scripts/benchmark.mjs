/** 固定合成规模的性能门槛；只输出统计，不输出目录或源码。 */
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { performance } from 'node:perf_hooks'
import { fileURLToPath } from 'node:url'
import { scan, summarize } from '../dist/index.js'

const groupsPerWorkspace = 48
const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url))
const routeRunner = `
  import { writeSync } from 'node:fs'
  import { pathToFileURL } from 'node:url'
  process.once('exit', () => writeSync(3, String(process.resourceUsage().maxRSS)))
  await import(pathToFileURL(process.argv[1]).href)
`

/** 两个工作区目录结构相同，仅一个在挂载时应用共享鉴权。 */
function prepareRouteWorkspaces(root, workspaces) {
  for (const [workspaceIndex, workspace] of workspaces.entries()) {
    const directory = join(root, workspace)
    mkdirSync(join(directory, 'routes'), { recursive: true })
    writeFileSync(join(directory, 'handlers.js'), `
      exports.listItems = function listItems(req, res) {
        res.json([])
      }
    `)
    const mounts = []
    const middleware = workspaceIndex === 0 ? 'requireAuth, ' : ''
    for (let index = 0; index < groupsPerWorkspace; index++) {
      writeFileSync(join(directory, 'routes', `group-${index}.js`), `
        const express = require('express')
        const { PrismaClient } = require('@prisma/client')
        const { listItems } = require('../handlers')
        const router = express.Router()
        const db = new PrismaClient()
        router.get('/items', listItems)
        router.post('/items', async (req, res) => {
          await db.item.create({ data: { name: 'benchmark' } })
          res.sendStatus(201)
        })
        module.exports = router
      `)
      mounts.push(`app.use('/api/group-${index}', ${middleware}require('./routes/group-${index}'))`)
    }
    writeFileSync(join(directory, 'server.js'), [
      "const express = require('express')",
      'const app = express()',
      'function requireAuth(req, res, next) {',
      '  if (!req.user) return res.sendStatus(401)',
      '  next()',
      '}',
      ...mounts,
    ].join('\n'))
  }
}

/** 通过构建后的 CLI 测量完整工作区流程，并从独立管道收集子进程峰值 RSS。 */
function benchmarkRouteWorkspaces(root) {
  const workspaces = ['apps/guarded', 'apps/open']
  prepareRouteWorkspaces(root, workspaces)
  const args = [cli, root, '--json', '--all', '--no-excerpts', ...workspaces.map(path => `--workspace=${path}`)]
  const durations = []
  const memory = []
  const maxAllowedMs = 4000
  const maxAllowedPeakRssMiB = 256
  const filesPerWorkspace = groupsPerWorkspace + 2
  const registrationsPerWorkspace = groupsPerWorkspace * 2
  const expectedRoutes = new Map(Array.from({ length: groupsPerWorkspace }, (_, index) =>
    [`routes/group-${index}.js`, `/api/group-${index}/items `]))
  for (let run = 0; run < 3; run++) {
    const started = performance.now()
    const child = spawnSync(process.execPath, ['--max-old-space-size=256', '--input-type=module', '-e', routeRunner, '--', ...args], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe', 'pipe'], timeout: 30_000, maxBuffer: 8 * 1024 * 1024,
    })
    durations.push(Math.round(performance.now() - started))
    if (child.error || child.signal || child.status !== 2) throw new Error('Workspace benchmark CLI failed or reported an unexpected exit code.')
    const peakRssKiB = Number(child.output[3])
    if (!Number.isFinite(peakRssKiB) || peakRssKiB <= 0) throw new Error('Workspace benchmark could not measure peak RSS.')
    memory.push(Math.ceil(peakRssKiB / 1024))
    const batch = JSON.parse(child.stdout)
    if (batch.kind !== 'workspace-report' || batch.partial || batch.exitCode !== 2 || batch.projects.length !== workspaces.length ||
        batch.counts.failed !== 0 || batch.counts.findings !== groupsPerWorkspace || batch.counts.blocking !== 0) {
      throw new Error(`Workspace benchmark batch coverage or verdict changed (${batch.counts.findings} findings, ${batch.counts.blocking} blocking, ${batch.counts.failed} failed workspaces).`)
    }
    for (const [index, project] of batch.projects.entries()) {
      const { report } = project
      if (project.path !== workspaces[index] || project.error !== null || project.exitCode !== (index === 0 ? 0 : 2) ||
          !report || report.partial || report.filesScanned !== filesPerWorkspace || report.errors.length || report.skipped.length ||
          report.expressRoutes?.registrations !== registrationsPerWorkspace ||
          report.expressRoutes.resolved !== registrationsPerWorkspace || report.expressRoutes.unresolved !== 0) {
        throw new Error('Workspace benchmark route coverage changed.')
      }
      const expected = index === 0 ? 0 : groupsPerWorkspace
      const reportedFiles = new Set(report.findings.map(finding => finding.file))
      if (report.findings.length !== expected || reportedFiles.size !== expected ||
          report.findings.some(finding => {
            const expectedPrefix = expectedRoutes.get(finding.file)
            return expectedPrefix === undefined || !finding.title.startsWith(expectedPrefix) ||
              finding.ruleId !== 'api/db-write-without-auth' || finding.severity !== 'P1' || finding.confidence !== 'likely'
          })) {
        throw new Error('Workspace benchmark guarded or open route findings changed.')
      }
    }
  }
  const medianMs = [...durations].sort((left, right) => left - right)[1]
  const peakRssMiB = Math.max(...memory)
  console.log(JSON.stringify({ scenario: 'express-workspaces', workspaces: workspaces.length,
    files: filesPerWorkspace * workspaces.length, registrations: registrationsPerWorkspace * workspaces.length,
    findings: groupsPerWorkspace, runs: durations.length, medianMs, maxAllowedMs, peakRssMiB, maxAllowedPeakRssMiB }))
  if (medianMs > maxAllowedMs || peakRssMiB > maxAllowedPeakRssMiB) process.exitCode = 1
}

const root=mkdtempSync(join(tmpdir(),'canship-benchmark-'))
try {
  for(let i=0;i<250;i++)writeFileSync(join(root,`module-${i}.ts`),`export const value${i} = ${i};\n`)
  const samples=[]
  for(let run=0;run<3;run++){
    const started=performance.now()
    const result=await scan(root)
    if(result.filesScanned!==250||summarize(result).exitCode!==0)throw new Error('Benchmark scan contract failed.')
    samples.push(Math.round(performance.now()-started))
  }
  const median=[...samples].sort((a,b)=>a-b)[1]
  console.log(JSON.stringify({files:250,runs:3,medianMs:median,maxAllowedMs:15000,heapMiB:Math.round(process.memoryUsage().heapUsed/1024/1024)}))
  if(median>15000)process.exitCode=1
  benchmarkRouteWorkspaces(root)
} finally {
  // 仅清理本次创建的合成项目。
  rmSync(root,{recursive:true,force:true})
}
