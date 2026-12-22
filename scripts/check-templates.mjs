import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { parseEnv } from 'node:util'

const read = file => readFileSync(file, 'utf8')
const compose = 'auth-portal-full-stack-dev_docker-compose.yml'
const template = 'auth-portal-full-stack-dev.env'
const defaults = parseEnv(read(template))
const version = read('VERSION').trim()
const source = read(compose)
const refs = new Set([...source.matchAll(/(?<!\$)\$\{(\w+)/g)].map(m => m[1]))
function check(condition, message) {
  if (!condition) throw new Error(message)
}
for (const key of refs) check(key in defaults, 'Missing template variable ' + key)
for (const key of Object.keys(defaults)) check(refs.has(key), 'Unused template variable ' + key)

// Never print the rendered Compose document or inherit deployment settings.
const docker = {
  win32: 'C:/Program Files/Docker/Docker/resources/bin/docker.exe',
  darwin: '/Applications/Docker.app/Contents/Resources/bin/docker',
  linux: '/usr/bin/docker'
}[process.platform]
check(docker, 'Unsupported Docker installation platform')
const env = { ...process.env }
for (const key of refs) delete env[key]
Object.assign(env, {
  POSTGRES_PASSWORD: randomBytes(32).toString('hex'),
  SESSION_SECRET: randomBytes(32).toString('hex'),
  DATA_KEY: randomBytes(32).toString('base64'),
  ADMIN_BOOTSTRAP_USERS: 'test:test@example.invalid'
})
function render(overrides, files = []) {
  const output = execFileSync(docker, ['compose', '--env-file', template, '-f', compose, ...files,
    'config', '--format', 'json'], { env: { ...env, ...overrides }, encoding: 'utf8' })
  return JSON.parse(output).services
}
const services = render({})
const stock = services.postgres
const base = read('postgres/Dockerfile').split(/\s+/)[1]
check(stock.image === base && !stock.build && !stock.user && stock.networks.authnet !== undefined,
  'Standard PostgreSQL must use the pinned upstream image on authnet')
const optional = render({}, ['-f', 'compose.postgres-hardened.yml'])
const db = optional.postgres
check(!db.image && db.build && db.user === '999:999' && db.cap_drop.includes('ALL') &&
  db.security_opt.includes('no-new-privileges:true') && db.environment.POSTGRES_HOST_AUTH_METHOD === 'scram-sha-256' &&
  Object.keys(db.networks).join() === 'database' && 'database' in optional['auth-portal'].networks,
  'Optional PostgreSQL isolation or build settings missing')
check(JSON.stringify(stock.volumes) === JSON.stringify(db.volumes), 'Database volume must be preserved')
const app = services['auth-portal']
check(app.image === defaults.AUTH_PORTAL_IMAGE, 'Local image mismatch')
for (const key of refs) {
  if (key === 'AUTH_PORTAL_IMAGE') continue
  const expected = env[key] ?? defaults[key]
  const target = key === 'POSTGRES_PASSWORD' ? services.postgres : app
  check(target.environment[key] === expected, 'Incorrect mapping for ' + key)
}
const image = 'modomofn/auth-portal:v' + version
const published = render({ AUTH_PORTAL_IMAGE: image, PORTAL_BACKGROUND_URL: '/example.png' })['auth-portal']
check(published.image === image && published.environment.PORTAL_BACKGROUND_URL === '/example.png',
  'Image or branding override was lost')
for (const key of ['EMBY_APP_VERSION', 'JELLYFIN_APP_VERSION']) {
  check(defaults[key] === version && source.includes(key + ': ${' + key + ':-' + version + '}'),
    key + ' must match VERSION in both templates')
}
check(read('README.md').includes('AUTH_PORTAL_IMAGE=' + image), 'README image tag must match VERSION')
console.log('Validated ' + refs.size + ' template variables and release ' + version)
