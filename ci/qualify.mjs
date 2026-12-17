// Public-tree qualification. Run from any directory: node ci/qualify.mjs
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const cwd = fileURLToPath(new URL('..', import.meta.url));
const env = { ...process.env, CARGO_TERM_COLOR: 'never', RUSTDOCFLAGS: '-D warnings' };
function run(program, ...args) {
  console.log('> ' + [program, ...args].join(' '));
  const result = spawnSync(program, args, { cwd, stdio: 'inherit', env });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
}
function capture(program, ...args) {
  const result = spawnSync(program, args, { cwd, env, encoding: 'utf8' });
  if (result.error) throw result.error;
  if (result.status !== 0) { process.stderr.write(result.stderr); process.exit(result.status ?? 1); }
  return result.stdout;
}

// Library crates a product may depend on. littlecore-netsim is test support.
const product = ['littlecore-wire', 'littlecore-json', 'littlecore-der', 'littlecore-uri', 'littlecore-rng',
  'littlecore-net', 'littlecore-tcp', 'littlecore-dns', 'littlecore-dhcp', 'littlecore-stack',
  'littlecore-http', 'littlecore-mqtt', 'littlecore-sntp'];
const targets = ['thumbv6m-none-eabi', 'thumbv8m.main-none-eabi'];

run('rustc', '-Vv');
for (const flags of [[], ['--all-features']]) {
  run('cargo', 'clippy', '--workspace', '--all-targets', '--locked', '--offline', ...flags, '--', '-D', 'warnings');
  run('cargo', 'test', '--workspace', '--all-targets', '--locked', '--offline', ...flags);
  run('cargo', 'test', '--workspace', '--doc', '--locked', '--offline', ...flags);
}

// The deterministic test generator must never reach a product build: for each
// product crate resolved alone for an ARM target, no `test-rng` feature is
// enabled and littlecore-netsim is not a normal dependency.
for (const crate of product) {
  const tree = capture('cargo', 'tree', '-q', '-p', crate, '-e', 'normal,features', '--target', targets[0],
    '--prefix', 'none', '--locked', '--offline');
  if (tree.includes('test-rng') || /^(littlecore-netsim|nist-drbg-rs) /m.test(tree)) {
    console.error('FAIL ' + crate + ': test randomness reachable from a product build');
    process.exit(1);
  }
  console.log('ok   ' + crate + ': no test-rng or verification dependencies');
}

for (const target of targets) {
  for (const crate of product) {
    run('cargo', 'build', '-p', crate, '--release', '--locked', '--offline', '--target', target);
  }
}
run('cargo', 'doc', '--workspace', '--all-features', '--no-deps', '--locked', '--offline');
console.log('QUALIFY PASS');
