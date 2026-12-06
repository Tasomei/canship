/** 在完整应用副本中加入成对检测样本，不改原快照、不执行项目代码。 */
import { cpSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { tmpdir } from 'node:os'
import { scan } from '../../src/engine.js'
import type { Confidence, ScanResult, Severity } from '../../src/types.js'

export interface ProjectFinding {
  rule: string
  severity: Severity
  confidence: Confidence
  file: string | null
  line: number | null
}
export interface ProjectCanary {
  id: string
  file: string
  content: string
  expected: ProjectFinding[]
}

/** 每个固定项目配一个开放样本和一个受限样本，预期差异只在新增文件。 */
export function projectCanaries(project: string): ProjectCanary[] {
  const canaries: ProjectCanary[] = [false, true].map(guarded => {
    let file: string
    let content: string
    let rule: string
    let severity: Severity = 'P1'
    let confidence: Confidence = 'certain'
    let line = 1
    if (project === 'nextjs-with-supabase' || project === 'supabase-nextjs-user-management') {
      file = 'app/canship-evaluation-actions.ts'
      content = "'use server';\nimport { createClient } from '@supabase/supabase-js';\n" +
        'const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);\n' +
        `export async function removeCanary() { ${guarded ? 'await requireAuth(); ' : ''}await db.from('canship_canary').delete(); }\n`
      rule = 'api/admin-db-access-without-auth'
      severity = 'P0'
      line = 4
    } else if (project === 'supabase-react-user-management') {
      file = 'supabase/migrations/99999999999999_canship_canary.sql'
      content = 'create table public.canship_canary (id uuid, user_id uuid);\n' +
        'alter table public.canship_canary enable row level security;\n' +
        `create policy canary on public.canship_canary for update using (${guarded ? 'auth.uid() = user_id' : 'true'});\n`
      rule = 'supabase/permissive-policy'
      line = 3
    } else if (project === 'firebase-auth') {
      file = 'canship-canary.rules.json'
      content = JSON.stringify({ rules: { '.write': guarded ? 'auth != null' : true } })
      rule = 'firebase/open-rules'
    } else if (project === 'firebase-firestore') {
      file = 'canship-canary.rules'
      content = `match /canary/{id} { allow write: if ${guarded ? 'request.auth != null' : 'true'}; }\n`
      rule = 'firebase/open-rules'
    } else if (project === 'nextlearn-dashboard') {
      // 两者都先鉴权，差别只在 SQL 写法：postgres.js 的 sql.unsafe 拼接与带标签模板。
      file = 'app/lib/canship-evaluation-actions.ts'
      content = "'use server';\nimport postgres from 'postgres';\n" +
        "const sql = postgres(process.env.POSTGRES_URL!, { ssl: 'require' });\n" +
        'export async function removeCanary(id: string) {\n  await requireAuth();\n' +
        `  await ${guarded ? 'sql`DELETE FROM invoices WHERE id = ${id}`' : "sql.unsafe(`DELETE FROM invoices WHERE id = '${id}'`)"};\n}\n`
      rule = 'injection/sql'
      line = 6
    } else if (project === 'express-multi-router') {
      file = 'canship-evaluation.js'
      content = "const express = require('express');\nconst { PrismaClient } = require('@prisma/client');\n" +
        'const app = express();\nconst router = express.Router();\nconst prisma = new PrismaClient();\n' +
        'function requireAuth(req, res, next) {\n  if (!req.user) return res.sendStatus(401);\n  next();\n}\n' +
        (guarded ? "app.use('/canship-canary', requireAuth);\n" : '\n') +
        "app.use('/canship-canary', router);\nrouter.post('/items', async (req, res) => {\n" +
        "  await prisma.item.create({ data: { name: 'canary' } });\n  res.sendStatus(201);\n});\n"
      rule = 'api/db-write-without-auth'
      confidence = 'likely'
      line = 13
    } else if (project === 'hono-stytch-auth') {
      file = 'api/canship-evaluation.ts'
      content = "import { Hono } from 'hono';\nimport { bearerAuth } from 'hono/bearer-auth';\n" +
        "import { createClient } from '@supabase/supabase-js';\n" +
        'const app = new Hono();\nconst router = new Hono();\n' +
        'const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);\n' +
        (guarded ? "app.use('/canship-canary/*', bearerAuth({ token: process.env.API_TOKEN }));\n" : '\n') +
        "router.post('/items', async (c) => {\n" +
        "  await db.from('items').insert({ name: 'canary' });\n  return c.text('Created', 201);\n});\n" +
        "app.route('/canship-canary', router);\n"
      rule = 'api/admin-db-access-without-auth'
      severity = 'P0'
      line = 9
    } else throw new Error('Unknown evaluation project.')
    return { id: guarded ? 'guarded-canary' : 'open-canary', file, content,
      expected: guarded ? [] : [{ rule, severity, confidence, file, line }] }
  })
  if (project === 'nextjs-with-supabase') {
    const file = 'app/api/canship-identity/route.ts'
    const prefix = "import {createClient} from '@supabase/supabase-js';\n" +
      'const db=createClient(process.env.SUPABASE_URL,process.env.SUPABASE_SERVICE_ROLE_KEY);\n'
    for (const verified of [false, true]) {
      canaries.push({ id: verified ? 'identity-verified' : 'identity-input', file,
        content: prefix + 'async function check(user){if(!user)throw new Error("denied");}\n' +
          'async function guard(value){await check(value);}\n' +
          `export async function DELETE(req){const user=${verified ? 'await getUser()' : 'req.body.user'};await guard(user);await db.from('canship_canary').delete();}\n`,
        expected: [{ rule: 'api/admin-db-access-without-auth', severity: 'P0', confidence: verified ? 'likely' : 'certain', file, line: 5 }] })
    }
    for (const guarded of [false, true]) {
      const check = 'if(!user)throw new Error("denied");'
      canaries.push({ id: guarded ? 'branches-guarded' : 'branches-open', file,
        content: prefix + `export async function DELETE(req){const user=await getUser();if(req.admin){${check}}else{${guarded ? check : 'log();'}}await db.from('canship_canary').delete();}\n`,
        expected: guarded ? [] : [{ rule: 'api/admin-db-access-without-auth', severity: 'P0', confidence: 'certain', file, line: 3 }] })
    }
  }
  return canaries
}

/** 副本位置由系统临时目录生成；拒绝路径越界和覆盖已有样本。 */
export async function scanWithCanary(source: string, canary: ProjectCanary): Promise<ScanResult> {
  const temp = mkdtempSync(join(tmpdir(), 'canship-project-canary-'))
  try {
    const copy = join(temp, 'project')
    const target = resolve(copy, canary.file)
    const path = relative(copy, target)
    if (!path || path === '..' || path.startsWith(`..${sep}`) || isAbsolute(path) || isAbsolute(canary.file)) {
      throw new Error('Invalid canary path.')
    }
    if (existsSync(resolve(source, canary.file))) throw new Error('Canary would overwrite a snapshot file.')
    cpSync(source, copy, { recursive: true, dereference: false, errorOnExist: true, force: false })
    mkdirSync(dirname(target), { recursive: true })
    writeFileSync(target, canary.content, { flag: 'wx' })
    return await scan(copy)
  } finally {
    // 仅移除本次创建的副本，不触碰输入快照。
    rmSync(temp, { recursive: true, force: true })
  }
}
