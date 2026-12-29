#!/usr/bin/env bun
import { parseArgs } from 'node:util'
import { readFileSync, writeFileSync, mkdirSync, existsSync, unlinkSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

const CONFIG_DIR = join(homedir(), '.config', 'ehl')
const CONFIG_FILE = join(CONFIG_DIR, 'config.json')

type Config = { server: string; token: string; label?: string }

function loadConfig(): Config | null {
  try {
    if (!existsSync(CONFIG_FILE)) return null
    return JSON.parse(readFileSync(CONFIG_FILE, 'utf8')) as Config
  } catch {
    return null
  }
}

function saveConfig(cfg: Config): void {
  mkdirSync(CONFIG_DIR, { recursive: true })
  writeFileSync(CONFIG_FILE, JSON.stringify(cfg, null, 2), { mode: 0o600 })
}

function removeConfig(): void {
  try { unlinkSync(CONFIG_FILE) } catch {}
}

function normalizeServer(input: string): string {
  let s = input.trim()
  if (!/^wss?:\/\//i.test(s) && !/^https?:\/\//i.test(s)) {
    s = (s.includes('localhost') || s.includes('127.0.0.1')) ? 'ws://' + s : 'wss://' + s
  }
  s = s.replace(/^https:\/\//i, 'wss://').replace(/^http:\/\//i, 'ws://')
  return s.replace(/\/$/, '')
}

function printHelp(): void {
  console.log(`Usage: lab <command> [options]

Commands:
  login <invite-code>   Log in with an invite code
  shell                 Open an interactive shell (default)
  run <command>         Run a single command and exit
  mesh <subcmd>         Internet sharing: status|gateway|client|off|run
  whoami                Show current session
  logout                Remove saved session

Options:
  -s, --server <url>    Server URL (default: saved or wss://localhost:8080)
  -h, --help            Show this help
  -v, --version         Show version

Environment:
  EHL_SERVER            Default server URL

Examples:
  lab login ABCD-EFGH-IJKL --server wss://lab.example.com
  lab shell
  lab run "nmap -sV 10.0.0.1"`)
}

const VERSION = '1.0.0'

function fail(msg: string): never {
  console.error(msg)
  process.exit(1)
}

async function connectWs(url: string): Promise<WebSocket> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url + '/ws')
    const timer = setTimeout(() => { try { ws.close() } catch {} ; reject(new Error('connection timeout')) }, 15000)
    ws.onopen = () => { clearTimeout(timer); resolve(ws) }
    ws.onerror = () => { clearTimeout(timer); reject(new Error('connection failed')) }
  })
}

async function doAuth(ws: WebSocket, cfg: { token?: string; invite?: string }): Promise<{ token: string; label: string }> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('auth timeout')), 15000)
    const onMsg = (ev: MessageEvent) => {
      let msg: any
      try { msg = JSON.parse(typeof ev.data === 'string' ? ev.data : new TextDecoder().decode(ev.data as ArrayBuffer)) } catch { return }
      if (msg.type === 'auth_ok') {
        clearTimeout(timer)
        ws.removeEventListener('message', onMsg)
        resolve({ token: msg.token, label: msg.label })
      } else if (msg.type === 'auth_fail') {
        clearTimeout(timer)
        ws.removeEventListener('message', onMsg)
        reject(new Error(msg.message || 'auth failed'))
      }
    }
    ws.addEventListener('message', onMsg)
    if (cfg.invite) ws.send(JSON.stringify({ type: 'auth', invite: cfg.invite }))
    else ws.send(JSON.stringify({ type: 'auth', token: cfg.token }))
  })
}

async function cmdLogin(args: string[], serverOpt?: string): Promise<void> {
  const code = args[0]
  if (!code) fail('Missing invite code. Usage: lab login <invite-code>')
  const server = normalizeServer(serverOpt || process.env.EHL_SERVER || 'localhost:8080')
  const ws = await connectWs(server)
  const { token, label } = await doAuth(ws, { invite: code })
  ws.close()
  saveConfig({ server, token, label })
  console.log(`Logged in as ${label}. Session saved.`)
}

function enterRawMode(): void {
  if (process.stdin.isTTY) {
    process.stdin.setRawMode(true)
    process.stdin.resume()
  }
}

function leaveRawMode(): void {
  try { if (process.stdin.isTTY) process.stdin.setRawMode(false) } catch {}
  process.stdin.pause()
}

async function runInteractive(ws: WebSocket, sendStart: () => void): Promise<void> {
  let exited = false
  const cleanup = () => {
    if (exited) return
    exited = true
    leaveRawMode()
    process.stdout.off('resize', onResize)
    try { ws.close() } catch {}
  }
  const onResize = () => {
    if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'resize', cols: process.stdout.columns || 80, rows: process.stdout.rows || 24 }))
  }
  process.stdout.on('resize', onResize)

  ws.addEventListener('message', (ev: MessageEvent) => {
    if (typeof ev.data === 'string') {
      let msg: any
      try { msg = JSON.parse(ev.data) } catch { return }
      if (msg.type === 'banner') { process.stdout.write(msg.text); return }
      if (msg.type === 'exit') { cleanup(); process.exit(msg.code ?? 0) }
      if (msg.type === 'error') { console.error(msg.message); cleanup(); process.exit(1) }
      if (msg.type === 'auth_fail') { console.error(msg.message); cleanup(); process.exit(1) }
      return
    }
    const buf = ev.data instanceof ArrayBuffer ? Buffer.from(ev.data) : Buffer.from(ev.data as any)
    process.stdout.write(buf)
  })
  ws.addEventListener('close', () => { cleanup(); process.exit(0) })
  ws.addEventListener('error', () => { cleanup(); process.exit(1) })

  // auth first
  const cfg = loadConfig()!
  await doAuth(ws, { token: cfg.token })
  // send initial resize + start
  ws.send(JSON.stringify({ type: 'resize', cols: process.stdout.columns || 80, rows: process.stdout.rows || 24 }))
  sendStart()
  enterRawMode()
  process.stdin.on('data', (chunk: Buffer) => {
    if (ws.readyState === 1) ws.send(new Uint8Array(chunk))
  })
}

async function cmdShell(serverOpt?: string): Promise<void> {
  const cfg = loadConfig()
  if (!cfg) fail('Not logged in. Run: lab login <invite-code>')
  if (serverOpt) cfg.server = normalizeServer(serverOpt)
  const ws = await connectWs(cfg.server)
  await runInteractive(ws, () => ws.send(JSON.stringify({ type: 'shell' })))
}

async function cmdRun(command: string, serverOpt?: string): Promise<void> {
  const cfg = loadConfig()
  if (!cfg) fail('Not logged in. Run: lab login <invite-code>')
  if (serverOpt) cfg.server = normalizeServer(serverOpt)
  const ws = await connectWs(cfg.server)
  await runInteractive(ws, () => ws.send(JSON.stringify({ type: 'exec', command })))
}

async function cmdWhoami(): Promise<void> {
  const cfg = loadConfig()
  if (!cfg) fail('Not logged in.')
  console.log(`server: ${cfg.server}`)
  console.log(`label:  ${cfg.label || '(unknown)'}`)
}

async function cmdLogout(): Promise<void> {
  removeConfig()
  console.log('Logged out.')
}

async function main(): Promise<void> {
  const { values, positionals } = parseArgs({
    args: process.argv.slice(2),
    options: {
      server: { type: 'string', short: 's' },
      help: { type: 'boolean', short: 'h' },
      version: { type: 'boolean', short: 'v' },
    },
    strict: false,
    allowPositionals: true,
  })

  if (values.version) { console.log(VERSION); return }
  if (values.help && positionals.length === 0) { printHelp(); return }

  const cmd = positionals[0]
  if (!cmd || cmd === 'shell') {
    // allow `lab` with no command -> shell
    if (cmd === undefined) {
      if (values.help) { printHelp(); return }
      await cmdShell(values.server as string | undefined)
      return
    }
    await cmdShell(values.server as string | undefined)
    return
  }

  switch (cmd) {
    case 'login':
      await cmdLogin(positionals.slice(1), values.server as string | undefined)
      break
    case 'run': {
      const command = positionals.slice(1).join(' ')
      if (!command) fail('Missing command. Usage: lab run <command>')
      await cmdRun(command, values.server as string | undefined)
      break
    }
    case 'mesh': {
      const subcmd = positionals[1]
      if (!subcmd) { printHelp(); return }
      const meshPath = process.env.MESH_BIN || '/usr/local/bin/lab-mesh'
      const meshArgs = [subcmd, ...positionals.slice(2)]
      const child = Bun.spawn([meshPath, ...meshArgs])
      const [stdout, stderr, code] = await Promise.all([
        new Response(child.stdout).text(),
        new Response(child.stderr).text(),
        child.exited,
      ])
      if (code === 0) { console.log(stdout) }
      else { console.error(stderr) }
      break
    }
    case 'whoami':
      await cmdWhoami()
      break
    case 'logout':
      await cmdLogout()
      break
    case 'help':
      printHelp()
      break
    default:
      // treat unknown as maybe a command to run? no
      fail(`Unknown command: ${cmd}. Run with --help.`)
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err))
  process.exit(1)
})