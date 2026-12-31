import assert from 'node:assert/strict';
import test from 'node:test';
import { commandArgv, ownTool, protectWindows, workspacePolicy, windowsTools } from './windows.mjs';

const cwd = 'D:\\任务\\演示';
const roots = ['C:\\Users\\sample\\.ssh', 'D:\\private', 'C:\\Users\\sample\\AppData\\Roaming\\VoxtPreview'];
const identity = p => p;
const info = (hard = false, link = false) => ({ isSymbolicLink: () => link, isFile: () => true, isDirectory: () => false, nlink: hard ? 2 : 1 });

test('document paths on a second volume with Unicode names', () => {
  const check = workspacePolicy(cwd, roots, identity, () => info());
  for (const file of ['notes.txt', '子文件夹\\演示.md', 'D:/任务/演示/1.csv', '.\\hello.txt', 'd:\\任务\\演示\\帮助.md']) check(file, true);
  assert.deepEqual(windowsTools, ['read', 'write', 'edit', 'pwsh', 'job_output', 'job_list', 'job_kill', 'ask_user_question']);
});

test('drive, private, executable, device, stream, traversal and startup names', () => {
  const check = workspacePolicy(cwd, roots, identity, () => {});
  for (const file of ['.env', '.ssh/secret', '.git/config', 'C:\\other\\a', '..\\x', 'd:foo', '\\\\server\\share\\x', '\\\\?\\d:\\x',
    '..\\演示-more\\x', 'd:\\PRIVATE\\a', 'NUL.txt', 'aux', 'a:b', 'file.txt:stream', 'x .\\me.txt', 'test.txt.', 'desktop.ini', 'task.lnk', 'x.PS1', 'cmd.exe']) {
    assert.throws(() => check(file, true), undefined, file);
  }
  for (const dir of ['C:\\Users\\sample', 'C:\\Users\\sample\\.SSH', 'D:\\PRIVATE\\sub', 'D:\\']) {
    assert.throws(() => workspacePolicy(dir, roots, identity, () => {}));
  }
});

test('reject aliases and multiply linked files on every dispatch', () => {
  for (const stat of [() => info(true), () => info(false, true)]) {
    assert.throws(() => workspacePolicy(cwd, roots, identity, stat)('sub\\file'));
  }
  assert.throws(() => workspacePolicy(cwd, roots, p => p === cwd ? p : 'D:\\private\\note.txt', () => info())('note.txt'));
});

const voxt = { voxt: 'Voxt.exe', list: 'private.json', drive: 'V:' };
const policy = ['--workspace', cwd, '--temp', 'C:\\t', '--mode', 'workspace-write', '--write-sid', 'S-1-4-1-2', '--temp-write-sid', 'S-1-4-3-4-1'];
const command = ['--', 'pwsh.exe', '-Command', 'dir'];
const runner = 'C:\\dsh\\dsh-sandbox-windows-acl\\lib\\runner.js';
const started = ['Voxt.exe', 'task-command', '--private', 'private.json', '--drive', 'V:', ...policy];

test('only the sandboxed form of a command starts, and through Voxt', () => {
  assert.deepEqual(commandArgv(['dsh.exe', runner, ...policy, ...command], voxt), [...started, ...command]);
  for (const argv of [['pwsh.exe', '-Command', 'dir'], ['dsh.exe', runner, ...command], ['dsh.exe', 'other.js', ...policy, ...command], ['dsh.exe', runner, ...policy], ['git']]) {
    assert.throws(() => commandArgv(argv, voxt), /only inside the task sandbox/);
  }
  assert.throws(() => commandArgv(['dsh.exe', runner, ...policy, ...command], { ...voxt, drive: '' }), /No drive letter/);
});

const home = 'C:\\Users\\sample';
const tool = (over = {}) => ({ isFile: () => true, nlink: 1n, dev: 1n, ino: 2n, mtimeNs: 3n, size: 4n, ...over });

test('a direct call of the own tool, and nothing near it', () => {
  const own = (line, real = identity, stat = () => tool()) => ownTool(line, home, real, stat)?.argv;
  for (const dir of ['bin', '.local\\bin', '.cargo\\bin', 'go\\bin', 'Go\\Bin']) {
    const file = `${home}\\${dir}\\check.exe`;
    assert.deepEqual(own(file), [file]);
    assert.deepEqual(own(`& "${file}" --all in.txt`), [file, '--all', 'in.txt']);
  }
  const file = home + '\\bin\\check.exe';
  for (const line of [undefined, '', 'check.exe', 'bin\\check.exe', file + '; dir', file + ' | more', file + ' && dir', file + ' $env:PATH', file + ' (dir)', file + ' "a b"', file + '\ndir', file + ' > out',
    `& "${file}' a`, home + '\\bin\\check.ps1', home + '\\bin\\sub\\check.exe', home + '\\bin\\..\\.ssh\\check.exe', home + '\\Downloads\\check.exe', 'C:\\Users\\other\\bin\\check.exe', '\\\\server\\bin\\check.exe']) {
    assert.equal(own(line), undefined, line);
  }
  assert.equal(own(file, () => home + '\\.ssh\\check.exe'), undefined);
  assert.equal(own(file, identity, () => tool({ nlink: 2n })), undefined);
  assert.equal(own(file, identity, () => tool({ isFile: () => false })), undefined);
  assert.equal(own(file, identity, () => { throw Error('ENOENT'); }), undefined);
});

// Runs on the real file system: only Windows has these paths.
test('the own tool runs once after approval, and a command never without the sandbox', { skip: process.platform !== 'win32' }, async t => {
  const { mkdtempSync, mkdirSync, realpathSync, rmSync, writeFileSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const home = mkdtempSync(realpathSync.native(tmpdir()) + '\\task-home-');
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const work = home + '\\work', file = home + '\\bin\\check.exe';
  for (const dir of [work, home + '\\bin']) mkdirSync(dir);
  writeFileSync(file, 'one');
  const hooks = {}, prompts = [];
  let answer = 'allowed-once';
  const ctx = {
    on: (name, hook) => { hooks[name] = hook; },
    fs: Object.fromEntries(['resolve', 'processPath', 'lstat', 'readText', 'readBytes', 'readByteRange', 'streamText', 'listDir', 'stat', 'writeText', 'writeBytes', 'editText', 'patchText', 'deleteFile', 'moveFile'].map(name => [name, () => {}])),
    subprocess: { spawn: options => options.argv, spawnTerminal: () => {} },
    waterfall: async (_, name, request) => { prompts.push([name, request.toolName, request.reason]); return answer; },
  };
  protectWindows(ctx, [home + '\\.ssh'], work, voxt, home);
  const call = (line, over) => ({ name: 'pwsh', arguments: { command: line }, token: {}, callId: 'c', signal: new AbortController().signal, agent: { session: { header: {} } }, ...over });
  const gate = exec => hooks['tools/pre-execute'].call(ctx, exec, async () => ({ kind: 'allow' }));
  const run = exec => hooks['tools/execute'](exec, async () => ctx.subprocess.spawn({ argv: ['dsh.exe', runner, ...policy, ...command] }));

  const plain = call('dir');
  assert.equal((await gate(plain)).kind, 'allow');
  assert.deepEqual(await run(plain), [...started, ...command]);
  assert.equal(prompts.length, 0);

  const once = call(file + ' -v');
  assert.equal((await gate(once)).kind, 'allow');
  assert.deepEqual(prompts, [['approval/request', 'pwsh', 'voxt-home-tool']]);
  assert.deepEqual(await run(once), [...started, '--', file, '-v']);
  assert.deepEqual(await run(once), [...started, ...command]); // the approval is spent

  answer = 'denied';
  assert.equal((await gate(call(file))).kind, 'deny');
  assert.equal((await gate(call(file, { agent: { session: { header: { parentSession: 'x' } } } }))).kind, 'deny');
  answer = 'allowed-once';
  const changed = call(file);
  await gate(changed);
  writeFileSync(file, 'other content');
  await assert.rejects(run(changed), /changed after it was approved/);
  assert.throws(() => ctx.subprocess.spawnTerminal(), /Terminals are unavailable/);
  assert.equal((await gate(call('dir', { name: 'web_fetch' }))).kind, 'deny');
  const asked = prompts.length;
  assert.equal((await gate(call('', { arguments: { command: 'dir', sandbox_permissions: 'danger-full-access' } }))).kind, 'deny');
  assert.equal(prompts.length, asked);
});
