import http from 'node:http'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { WebSocketServer, WebSocket } from 'ws'
import * as pty from 'node-pty'

const PORT = Number(process.env.PORT || 8080)
const DATA_DIR = process.env.DATA_DIR || path.join(process.cwd(), 'data')
const SHELL = process.env.SHELL_PATH || '/bin/bash'
const WORKDIR = process.env.WORKDIR || '/lab'
const MAX_SESSIONS = Number(process.env.MAX_SESSIONS || 50)
const INVITE_DEFAULT_USES = Number(process.env.INVITE_DEFAULT_USES || 1)
const INVITE_DEFAULT_DAYS = Number(process.env.INVITE_DEFAULT_DAYS || 30)
const LAB_UID = Number(process.env.LAB_UID || process.getuid?.() || 0)
const LAB_GID = Number(process.env.LAB_GID || process.getgid?.() || 0)
const MESH_KEY = process.env.MESH_KEY || ''
const SESSION_TTL_MS = Number(process.env.SESSION_TTL_HOURS || 24) * 3600000
const ADMIN_KEY = process.env.ADMIN_KEY || ''

fs.mkdirSync(DATA_DIR, { recursive: true })
const INVITES_FILE = path.join(DATA_DIR, 'invites.json')
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json')

type Invite = {
  id: string
  hash: string
  label: string
  maxUses: number
  uses: number
  expiresAt: number | null
  revoked: boolean
  createdAt: number
}

type Session = {
  tokenHash: string
  label: string
  createdAt: number
  expiresAt: number
}

function readJson<T>(file: string, fallback: T): T {
  try {
    if (!fs.existsSync(file)) return fallback
    return JSON.parse(fs.readFileSync(file, 'utf8')) as T
  } catch {
    return fallback
  }
}

function writeJson(file: string, data: unknown): void {
  const tmp = file + '.tmp'
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2))
  fs.renameSync(tmp, file)
}

function sha256(s: string): string {
  return crypto.createHash('sha256').update(s).digest('hex')
}

function randomToken(): string {
  return crypto.randomBytes(32).toString('hex')
}

function randomId(): string {
  return crypto.randomBytes(8).toString('hex')
}

function generateCode(): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
  const groups: string[] = []
  for (let g = 0; g < 3; g++) {
    let gstr = ''
    for (let i = 0; i < 4; i++) gstr += chars[Math.floor(Math.random() * chars.length)]
    groups.push(gstr)
  }
  return groups.join('-')
}

// ---------- stores ----------
function loadInvites(): Invite[] {
  const d = readJson<{ invites: Invite[] }>(INVITES_FILE, { invites: [] })
  return d.invites || []
}
function saveInvites(invites: Invite[]): void {
  writeJson(INVITES_FILE, { invites })
}
function loadSessions(): Session[] {
  const d = readJson<{ sessions: Session[] }>(SESSIONS_FILE, { sessions: [] })
  return d.sessions || []
}
function saveSessions(sessions: Session[]): void {
  writeJson(SESSIONS_FILE, { sessions })
}

function findInvite(code: string): Invite | null {
  const hash = sha256(code.trim().toUpperCase())
  const now = Date.now()
  for (const inv of loadInvites()) {
    if (inv.hash !== hash) continue
    if (inv.revoked) continue
    if (inv.uses >= inv.maxUses) continue
    if (inv.expiresAt && now > inv.expiresAt) continue
    return inv
  }
  return null
}

function redeemInvite(code: string): { token: string; label: string } | null {
  const inv = findInvite(code)
  if (!inv) return null
  const invites = loadInvites()
  const target = invites.find((i) => i.id === inv.id)
  if (!target) return null
  target.uses += 1
  saveInvites(invites)
  const token = randomToken()
  const sessions = loadSessions()
  sessions.push({ tokenHash: sha256(token), label: inv.label || 'student', createdAt: Date.now(), expiresAt: Date.now() + SESSION_TTL_MS })
  saveSessions(sessions)
  return { token, label: inv.label || 'student' }
}

function findSession(token: string): Session | null {
  const hash = sha256(token)
  const sessions = loadSessions()
  const now = Date.now()
  const valid = sessions.filter((s) => (s.expiresAt || s.createdAt + SESSION_TTL_MS) > now)
  if (valid.length !== sessions.length) saveSessions(valid)
  return valid.find((s) => s.tokenHash === hash) || null
}

function revokeSession(tokenPrefix: string): boolean {
  const sessions = loadSessions()
  const idx = sessions.findIndex((s) => s.tokenHash.startsWith(tokenPrefix))
  if (idx === -1) return false
  sessions.splice(idx, 1)
  saveSessions(sessions)
  return true
}

// ---------- admin cli ----------
function createInvite(label: string, uses: number, days: number | null): string {
  const code = generateCode()
  const invites = loadInvites()
  invites.push({
    id: randomId(),
    hash: sha256(code),
    label,
    maxUses: uses,
    uses: 0,
    expiresAt: days ? Date.now() + days * 86400000 : null,
    revoked: false,
    createdAt: Date.now(),
  })
  saveInvites(invites)
  return code
}

function parseArgs(argv: string[]): Record<string, string | boolean> {
  const out: Record<string, string | boolean> = {}
  const pos: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a.startsWith('--')) {
      const key = a.slice(2)
      const next = argv[i + 1]
      if (next && !next.startsWith('--')) { out[key] = next; i++ } else { out[key] = true }
    } else {
      pos.push(a)
    }
  }
  out._pos = pos as any
  return out
}

function runAdmin(argv: string[]): void {
  const [group, action, ...rest] = argv
  if (group === 'invite') {
    if (action === 'create') {
      const opts = parseArgs(rest)
      const label = (opts.label as string) || 'student'
      const uses = Number(opts.uses || INVITE_DEFAULT_USES)
      const days = opts.days === false ? null : Number(opts.days || INVITE_DEFAULT_DAYS)
      const code = createInvite(label, uses, days)
      console.log('Invite code (shown once):', code)
      console.log('label:', label, 'uses:', uses, 'expires days:', days ?? 'never')
      return
    }
    if (action === 'list') {
      const invites = loadInvites()
      if (invites.length === 0) { console.log('no invites'); return }
      for (const inv of invites) {
        console.log(`${inv.id}  ${inv.label}  uses=${inv.uses}/${inv.maxUses}  revoked=${inv.revoked}  expires=${inv.expiresAt ? new Date(inv.expiresAt).toISOString() : 'never'}`)
      }
      return
    }
    if (action === 'revoke') {
      const id = rest[0]
      if (!id) { console.error('usage: invite revoke <id>'); process.exit(1) }
      const invites = loadInvites()
      const inv = invites.find((i) => i.id === id || i.id.startsWith(id))
      if (!inv) { console.error('not found'); process.exit(1) }
      inv.revoked = true
      saveInvites(invites)
      console.log('revoked', inv.id)
      return
    }
    console.error('usage: invite create|list|revoke')
    process.exit(1)
  }
  if (group === 'session' || group === 'sessions') {
    if (action === 'list') {
      const sessions = loadSessions()
      for (const s of sessions) console.log(s.tokenHash.slice(0, 12), s.label, new Date(s.createdAt).toISOString())
      return
    }
    if (action === 'revoke') {
      const prefix = rest[0]
      if (!prefix) { console.error('usage: sessions revoke <token-prefix>'); process.exit(1) }
      console.log(revokeSession(prefix) ? 'revoked' : 'not found')
      return
    }
    console.error('usage: sessions list|revoke')
    process.exit(1)
  }
  console.error('usage: invite ... | sessions ...')
  process.exit(1)
}

// ---------- rate limit ----------
const rateMap = new Map<string, { count: number; reset: number }>()
function rateLimited(ip: string): boolean {
  const now = Date.now()
  // Drop expired entries to keep the map bounded.
  for (const [k, v] of rateMap) {
    if (now > v.reset) rateMap.delete(k)
  }
  const entry = rateMap.get(ip)
  if (!entry || now > entry.reset) {
    rateMap.set(ip, { count: 1, reset: now + 300000 })
    return false
  }
  entry.count += 1
  if (entry.count > 10) return true
  return false
}

// ---------- server ----------
let activeSessions = 0

const httpServer = http.createServer((req: any, res: any) => {
  if (req.url === '/health') {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ ok: true, sessions: activeSessions, max: MAX_SESSIONS }))
    return
  }
  if (req.url === '/mesh/gateways' && req.method === 'POST') {
    let body = ''
    let tooBig = false
    req.on('data', function(chunk: any) { body += chunk; if (body.length > 4096) tooBig = true })
    req.on('end', function() {
      if (tooBig) { res.writeHead(413); res.end('too large'); return }
      let parsed: any
      try { parsed = JSON.parse(body) } catch (e) {
        res.writeHead(400)
        res.end('invalid json')
        return
      }
      // Verify mesh key if configured
      if (MESH_KEY && parsed && parsed.key !== MESH_KEY) {
        res.writeHead(403)
        res.end('invalid mesh key')
        return
      }
      const gateways = readJson<any[]>(path.join(DATA_DIR, 'mesh-gateways.json'), [])
      // Remove stale entries (older than 2 min)
      const now = Date.now()
      const fresh = gateways.filter(function(g: any) { return now - (g.updated || 0) < 120000 })
      // Add/update this gateway
      const host = (parsed && parsed.host) || req.socket.remoteAddress || 'unknown'
      const port = (parsed && parsed.port) || 1080
      const existing = fresh.findIndex(function(g: any) { return g.host === host && g.port === port })
      const entry = { host: host, port: port, updated: now }
      if (existing >= 0) {
        fresh[existing] = entry
      } else {
        fresh.push(entry)
      }
      writeJson(path.join(DATA_DIR, 'mesh-gateways.json'), fresh)
      res.writeHead(200)
      res.end('registered')
    })
    return
  }
  if (req.url === '/mesh/gateways' && req.method === 'GET') {
    const gateways = readJson<any[]>(path.join(DATA_DIR, 'mesh-gateways.json'), [])
    const now = Date.now()
    const fresh = gateways.filter((g: any) => now - (g.updated || 0) < 120000)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ gateways: fresh }))
    return
  }
  if (req.url === '/admin/invites' && req.method === 'POST') {
    if (!ADMIN_KEY) {
      res.writeHead(404)
      res.end()
      return
    }
    const provided = String(req.headers['x-admin-key'] || '')
    const a = Buffer.from(provided)
    const b = Buffer.from(ADMIN_KEY)
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      res.writeHead(403)
      res.end('forbidden')
      return
    }
    const ip = req.socket.remoteAddress || 'unknown'
    if (rateLimited(ip)) {
      res.writeHead(429)
      res.end('too many attempts')
      return
    }
    let body = ''
    let tooBig = false
    req.on('data', function(chunk: any) {
      body += chunk
      if (body.length > 4096) { tooBig = true }
    })
    req.on('end', function() {
      if (tooBig) { res.writeHead(413); res.end('too large'); return }
      let parsed: any = {}
      try { if (body) parsed = JSON.parse(body) } catch (e) {
        res.writeHead(400)
        res.end('invalid json')
        return
      }
      const label = (parsed && parsed.label) ? String(parsed.label).slice(0, 64) : 'student'
      const usesRaw = (parsed && parsed.uses !== undefined) ? Number(parsed.uses) : INVITE_DEFAULT_USES
      const uses = Math.min(1000, Number.isFinite(usesRaw) && usesRaw > 0 ? Math.floor(usesRaw) : INVITE_DEFAULT_USES)
      const days = (parsed && parsed.days === null) ? null : (() => {
        const d = (parsed && parsed.days !== undefined) ? Number(parsed.days) : INVITE_DEFAULT_DAYS
        return Math.min(365, Number.isFinite(d) && d > 0 ? Math.floor(d) : INVITE_DEFAULT_DAYS)
      })()
      const code = createInvite(label, uses, days)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ code, label, uses, days }))
    })
    return
  }
  res.writeHead(404)
  res.end()
})

const wss = new WebSocketServer({ server: httpServer, path: '/ws', maxPayload: 64 * 1024 })

wss.on('connection', (ws: WebSocket, req) => {
  const ip = (req.socket.remoteAddress || 'unknown')
  let authenticated = false
  let label = ''
  let term: pty.IPty | null = null
  let started = false
  let closed = false

  const authTimer = setTimeout(() => {
    if (!authenticated) { try { ws.close() } catch {} }
  }, 15000)

  const startTimer = setTimeout(() => {
    if (authenticated && !started) {
      // default to interactive shell
      startSession('shell')
    }
  }, 10000)

  function cleanup() {
    if (closed) return
    closed = true
    if (term) {
      try { term.kill() } catch {}
      activeSessions = Math.max(0, activeSessions - 1)
      term = null
    }
    clearTimeout(authTimer)
    clearTimeout(startTimer)
  }

  function startSession(mode: 'shell' | 'exec', command?: string) {
    if (started) return
    if (activeSessions >= MAX_SESSIONS) {
      try { ws.send(JSON.stringify({ type: 'error', message: 'server full, try later' })) } catch {}
      try { ws.close() } catch {}
      return
    }
    started = true
    activeSessions += 1
    const args = mode === 'exec' ? ['-c', command || ''] : []
    try {
      term = pty.spawn(SHELL, args, {
        name: 'xterm-256color',
        cols: 80,
        rows: 24,
        cwd: fs.existsSync(WORKDIR) ? WORKDIR : process.cwd(),
        env: { PATH: process.env.PATH || '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', HOME: '/home/lab', USER: 'lab', TERM: 'xterm-256color', LANG: process.env.LANG || 'C.UTF-8' },
        uid: LAB_UID,
        gid: LAB_GID,
      })
    } catch (e) {
      activeSessions = Math.max(0, activeSessions - 1)
      started = false
      try { ws.send(JSON.stringify({ type: 'error', message: String(e) })) } catch {}
      try { ws.close() } catch {}
      return
    }
    term.onData((d: string) => {
      if (ws.readyState === WebSocket.OPEN) {
        try { ws.send(Buffer.from(d, 'utf8'), { binary: true }) } catch {}
      }
    })
    term.onExit(({ exitCode }) => {
      if (ws.readyState === WebSocket.OPEN) {
        try { ws.send(JSON.stringify({ type: 'exit', code: exitCode })) } catch {}
        try { ws.close() } catch {}
      }
      cleanup()
    })
    // welcome banner
    try { ws.send(JSON.stringify({ type: 'banner', text: `Welcome ${label}. Shared workspace: ${WORKDIR}\n` })) } catch {}
  }

  ws.on('message', (data: any, isBinary: boolean) => {
    if (!authenticated) {
      let msg: any
      try { msg = JSON.parse(typeof data === 'string' ? data : (data as Buffer).toString('utf8')) } catch {
        try { ws.close() } catch {}
        return
      }
      if (msg?.type !== 'auth') { try { ws.close() } catch {}; return }
      if (rateLimited(ip)) {
        try { ws.send(JSON.stringify({ type: 'auth_fail', message: 'too many attempts' })) } catch {}
        try { ws.close() } catch {}
        return
      }
      let result: { token: string; label: string } | null = null
      if (msg.token) {
        const sess = findSession(msg.token)
        if (sess) result = { token: msg.token, label: sess.label }
      } else if (msg.invite) {
        result = redeemInvite(String(msg.invite))
      }
      if (!result) {
        try { ws.send(JSON.stringify({ type: 'auth_fail', message: 'invalid or expired credentials' })) } catch {}
        try { ws.close() } catch {}
        return
      }
      authenticated = true
      label = result.label
      clearTimeout(authTimer)
      try { ws.send(JSON.stringify({ type: 'auth_ok', token: result.token, label: result.label })) } catch {}
      return
    }

    if (isBinary) {
      if (term) {
        try { term.write((data as Buffer).toString('utf8')) } catch {}
      }
      return
    }

    let msg: any
    try { msg = JSON.parse((data as Buffer).toString('utf8')) } catch { return }
    if (msg?.type === 'resize') {
      if (term && msg.cols && msg.rows) {
        try { term.resize(Number(msg.cols), Number(msg.rows)) } catch {}
      }
      return
    }
    if (msg?.type === 'shell') { startSession('shell'); return }
    if (msg?.type === 'exec') { startSession('exec', String(msg.command || '')); return }
  })

  ws.on('close', () => { cleanup() })
  ws.on('error', () => { cleanup() })
})

httpServer.listen(PORT, () => {
  console.log(`lab server listening on ${PORT}`)
})

// ---------- admin entry ----------
const argv = process.argv.slice(2)
if (argv[0] === 'invite' || argv[0] === 'session' || argv[0] === 'sessions') {
  // normalize: allow `invite ...` directly
  if (argv[0] === 'invite') runAdmin(['invite', ...argv.slice(1)])
  else runAdmin([argv[0], ...argv.slice(1)])
  process.exit(0)
}
if (argv[0] === 'admin') {
  runAdmin(argv.slice(1))
  process.exit(0)
}