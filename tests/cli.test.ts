import { expect, test } from 'bun:test'

async function run(...args: string[]) {
  const child = Bun.spawn([process.execPath, 'src/cli.ts', ...args], {
    cwd: new URL('..', import.meta.url).pathname,
    stdout: 'pipe',
    stderr: 'pipe',
  })
  const [stdout, stderr, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ])
  return { stdout, stderr, code }
}

test('shows help', async () => {
  const result = await run('--help')
  expect(result.code).toBe(0)
  expect(result.stdout).toContain('Usage: lab')
  expect(result.stdout).toContain('login')
})

test('shows version', async () => {
  const result = await run('--version')
  expect(result.code).toBe(0)
  expect(result.stdout.trim()).toBe('1.0.0')
})

test('unknown command fails with help hint', async () => {
  const result = await run('frobnicate')
  expect(result.code).toBe(1)
  expect(result.stderr).toContain('--help')
})
