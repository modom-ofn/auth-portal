import { existsSync, readFileSync } from 'node:fs'
import { posix } from 'node:path'

const version = readFileSync('VERSION', 'utf8').trim().replace(/^v/, '')
if (!/^\d+\.\d+\.\d+(?:-(?:alpha|beta|rc)\.\d+)?$/.test(version)) {
  throw new Error('Invalid VERSION')
}
const tag = 'v' + version
if (process.argv[2] && process.argv[2] !== tag) throw new Error('Tag and VERSION disagree')

const file = 'docs/release-' + version + '.md'
const notes = readFileSync(file, 'utf8').trim()
if (notes.split(/\r?\n/, 1)[0] !== '# AuthPortal ' + tag) {
  throw new Error('Check release heading in ' + file)
}

// A GitHub release has no docs/ directory. Resolve local Markdown links
// against the tagged checkout before GitHub appends its generated notes.
const body = notes.replace(/\]\(([^)\s]+)\)/g, (link, target) => {
  if (target.startsWith('https://') || target.startsWith('#')) return link
  const [relative, anchor] = target.split('#')
  const path = posix.join('docs', relative)
  if (path.startsWith('../') || !existsSync(path)) throw new Error('Invalid release link: ' + target)
  return '](https://github.com/modom-ofn/auth-portal/blob/' + tag + '/' + path +
    (anchor ? '#' + anchor : '') + ')'
})
console.log(body + '\n')
