// Expose document operations and commands only, even for resumed sessions.
// DeepSeek's own Windows sandbox limits what a command writes, not what it
// reads, so commands start through Voxt (internal/taskcommand) instead.
import { AsyncLocalStorage } from 'node:async_hooks';
import { lstatSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { win32 as path } from 'node:path';

export const windowsTools = Object.freeze(['read', 'write', 'edit', 'pwsh', 'job_output', 'job_list', 'job_kill', 'ask_user_question']);
const refused = 'Use an ordinary document inside the task folder. Do not use another tool.';
const key = name => path.normalize(name).normalize().toLowerCase().replace(/\\+$/, '') + '\\';
const local = name => typeof name === 'string' && /^[a-z]:\\/i.test(name) &&
  !/[:\x00-\x1f<>"|?*]/.test(name.slice(2)) && !/[ .](?:\\|$)/.test(name);
const reserved = /^(?:con|nul|aux|prn|clock\$|conin\$|conout\$|lpt[1-9¹²³]|com[1-9¹²³])(?:\.|$)/i;
const hidden = /^(?:\.git|\.ssh|\.aws|\.gnupg|\.kube|\.dsh|\.codex|\.env(?:\..*)?|\.netrc|\.git-credentials|\.npmrc|desktop\.ini|autorun\.inf)$/i;
const launchable = /\.(?:lnk|url|scf|exe|com|msi|msp|reg|cpl|scr|dll|bat|cmd|ps1|vbs|vbe|wsf|hta|jse)$/i;

export function workspacePolicy(cwd, roots, real = realpathSync.native, stat = lstatSync) {
  if (!Array.isArray(roots) || !roots.length || !roots.every(local) || !local(cwd)) throw Error('Missing private task paths');
  const root = key(real(cwd));
  const privatePaths = roots.map(key);
  if (!local(root) || path.dirname(root) === root || privatePaths.some(p => root.startsWith(p) || p.startsWith(root))) {
    throw Error('Choose a separate task folder.');
  }
  function verify(name, writing = false) {
    // Refuse device/UNC names and alternate streams before any filesystem
    // operation. Never resolve a network name just to check its identity.
    if (typeof name !== 'string' || !name || /^(?:[\\/]|[a-z]:(?![\\/]))/i.test(name)) throw Error(refused);
    const full = path.resolve(cwd, name);
    if (!local(full) || !key(full).startsWith(root)) throw Error(refused);
    const relative = path.relative(cwd, full);
    if (!relative) {
      if (writing) throw Error(refused);
      return;
    }
    if (writing && launchable.test(full)) throw Error(refused);
    let at = cwd;
    for (const part of relative.split('\\')) {
      if (hidden.test(part) || reserved.test(part) || part === '..' || /[. ]$/.test(part)) throw Error(refused);
      at = path.join(at, part);
      const info = stat(at, { throwIfNoEntry: false });
      if (!info) continue;
      if (info.isSymbolicLink() || (!info.isDirectory() && (!info.isFile() || info.nlink !== 1))) throw Error(refused);
      const canonical = key(real(at));
      if (canonical !== key(at) || !canonical.startsWith(root) || privatePaths.some(p => canonical.startsWith(p))) throw Error(refused);
    }
  }
  return verify;
}

const toolDir = /^(?:bin|\.local\\bin|\.cargo\\bin|go\\bin)$/i;

// A direct call of one of the user's own tools, with simple arguments. As on
// a Mac, only that file can qualify, not its folder or what a link leads to.
export function ownTool(command, home, real = realpathSync.native, stat = lstatSync) {
  const match = typeof command === 'string' && /^(?:& *(["'])([^"'`$]+)\1|([^\s"'`$&|;]+))((?: +[\w./\\+=:@-]+)*)$/.exec(command);
  const file = match && (match[2] ?? match[3]);
  if (!file || !local(file) || !/\.exe$/i.test(file) || !toolDir.test(path.relative(home, path.dirname(file)))) return;
  try {
    const info = stat(file, { bigint: true });
    if (key(real(file)) !== key(file) || !info.isFile() || info.nlink !== 1n) return;
    return { argv: [file, ...match[4].split(' ').filter(Boolean)], version: [info.dev, info.ino, info.mtimeNs, info.size].join(':') };
  } catch { return; }
}

// The SDK's sandboxed command is its program, its runner, and the runner's
// arguments. Anything else has no sandbox, such as a command the model asked
// to run without one: it never runs.
export function commandArgv(argv, { voxt, list, drive }, tool) {
  const command = argv.indexOf('--');
  if (!/[\\/]runner\.js$/.test(argv[1] ?? '') || argv[2] !== '--workspace' || command < 0) throw Error('Commands run only inside the task sandbox.');
  if (!drive) throw Error('No drive letter is free for the task folder. Tell the user.');
  return [voxt, 'task-command', '--private', list, '--drive', drive, ...argv.slice(2, command + 1), ...tool ?? argv.slice(command + 1)];
}

export function protectWindows(ctx, roots, cwd, voxt, home = realpathSync.native(homedir())) {
  const check = workspacePolicy(cwd, roots);
  const active = new AsyncLocalStorage();
  const grants = new WeakMap();
  const fs = ctx.fs;
  ctx.on('tools/pre-execute', async function (exec, next) {
    if (!windowsTools.includes(exec.name)) return { kind: 'deny', reason: refused };
    // The SDK would ask the user about a command without the sandbox, which never runs here.
    if (exec.name === 'pwsh' && exec.arguments.sandbox_permissions === 'danger-full-access') {
      return { kind: 'deny', reason: 'Commands work only inside the task folder. If you need another file, ask the user to put it there.' };
    }
    const tool = exec.name === 'pwsh' && ownTool(exec.arguments.command, home);
    if (tool) {
      const { agent, signal, callId } = exec;
      if (!agent || exec.parent || agent.session.header.parentSession || !callId) return { kind: 'deny', reason: 'Run this tool in the main task.' };
      const gate = await next();
      if (gate.kind !== 'allow') return gate;
      const stopped = new Promise(resolve => signal.addEventListener('abort', () => resolve('cancelled'), { once: true }));
      if (signal.aborted) return { kind: 'cancel' };
      const answer = await Promise.race([stopped, ctx.waterfall(this, 'approval/request', {
        agent, signal, callId, toolName: exec.name, reason: 'voxt-home-tool',
      }, () => Promise.resolve('unavailable'))]);
      if (signal.aborted) return { kind: 'cancel' };
      if (answer !== 'allowed-once') return { kind: 'deny', reason: 'Access declined. Stop.' };
      grants.set(exec.token, { command: exec.arguments.command, version: tool.version });
      return gate;
    }
    if (['read', 'write', 'edit'].includes(exec.name)) {
      try {
        const file = exec.arguments.file_path;
        const write = exec.name !== 'read';
        check(file, write);
        const resolved = await fs.resolve(file, { signal: exec.signal });
        check(fs.processPath(resolved), write);
      } catch {
        return { kind: 'deny', reason: refused };
      }
    }
    return next();
  }, { prepend: true });
  ctx.on('tools/execute', (exec, next) => {
    if (!windowsTools.includes(exec.name)) throw Error(refused);
    const grant = grants.get(exec.token);
    grants.delete(exec.token);
    return active.run({ grant }, next);
  }, { prepend: true });
  const reads = ['readText', 'readBytes', 'readByteRange', 'streamText', 'listDir', 'stat'];
  const writes = ['writeText', 'writeBytes', 'editText', 'patchText', 'deleteFile', 'moveFile'];
  for (const name of [...reads, ...writes]) {
    const run = fs[name].bind(fs);
    fs[name] = (target, ...args) => {
      if (active.getStore() || writes.includes(name)) {
        check(fs.processPath(target), writes.includes(name));
        if (name === 'moveFile') check(fs.processPath(args[0]), true);
      }
      return run(target, ...args);
    };
  }
  const lstat = fs.lstat.bind(fs);
  fs.lstat = (file, options, ...args) => {
    if (active.getStore()) check(path.resolve(options?.cwd ?? cwd, file));
    return lstat(file, options, ...args);
  };
  const spawn = ctx.subprocess.spawn.bind(ctx.subprocess);
  ctx.subprocess.spawn = (options, ...args) => {
    const grant = active.getStore()?.grant;
    const tool = grant && ownTool(grant.command, home);
    if (grant && tool?.version !== grant.version) throw Error('The tool changed after it was approved.');
    return spawn({ ...options, argv: commandArgv(options.argv, voxt, tool?.argv) }, ...args);
  };
  ctx.subprocess.spawnTerminal = () => { throw Error('Terminals are unavailable for Windows tasks.'); };
}
