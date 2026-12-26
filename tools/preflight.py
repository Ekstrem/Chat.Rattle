"""Local Windows diagnostic, NOT the Rattle compiler. Never change the working tree."""
import argparse
import os
import re
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN = 'a38df5bef702524c490adac9f926b3b7c4fc22f1'
OUT = ROOT / '.tools' / 'preflight'


def foreign_abi(source, expected=5):
    # Rattle's generated C shims expand each slice as pointer + length.
    # rustc on Win64 otherwise hands the C function a pointer to a fat pointer.
    wrappers = []

    def expand(m):
        name, args, result = m.groups()
        if '[u8]' not in args:
            return m[0]
        if name == 'dtf_pg_open_socket':
            # The pinned C function is a fail-closed stub on Windows. The
            # diagnostic uses real loopback libpq with the same validated DSN,
            # never another host or a retry on authentication failure.
            wrappers.append('''unsafe fn dtf_pg_open_socket(config: &[u8], _: &[u8], missing: &mut [u8]) -> *mut u8 {
    missing[0] = 0;
    let Some(rest) = config.strip_prefix(b"host=/messages-preflight ") else { return std::ptr::null_mut(); };
    let mut tcp = b"host=127.0.0.1 hostaddr=127.0.0.1 ".to_vec();
    tcp.extend_from_slice(rest);
    dtf_pg_open(&tcp)
}''')
            return ''
        raw, values = [], []
        for arg in args.split(', '):
            key, ty = arg.split(': ')
            if '[u8]' in ty:
                mutable = 'mut' in ty
                raw.extend([key + (': *mut u8' if mutable else ': *const u8'), key + '_size: usize'])
                values.extend([key + ('.as_mut_ptr()' if mutable else '.as_ptr()'), key + '.len()'])
            else:
                raw.append(arg)
                values.append(key)
        wrappers.append(f'unsafe fn {name}({args}){result} {{ raw_{name}({", ".join(values)}) }}')
        return f'#[link_name="{name}"] fn raw_{name}({", ".join(raw)}){result};'

    src = re.sub(r'fn (dtf_pg_\w+|messages_hs256)\(([^)]*)\)([^;]*);', expand, source)
    if len(wrappers) != expected:
        raise ValueError('unexpected pinned C ABI')
    return src + '\n' + '\n'.join(wrappers)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--lib', type=Path, default=ROOT.parent / 'DigiTFactory.Rattle.Libraries')
    cli.add_argument('--pg', type=Path, default=ROOT / '.tools' / 'pg')
    cli.add_argument('--rustc', type=Path, required=True)
    cli.add_argument('--gcc', type=Path, required=True)
    args = cli.parse_args()
    if os.name != 'nt':
        cli.error('This preflight is for Windows GNU; on Linux build the .rt sources directly.')
    OUT.mkdir(exist_ok=True, parents=True)
    pg = args.pg.resolve()
    rustc, gcc = args.rustc.resolve(), args.gcc.resolve()
    path = os.pathsep.join(map(str, [pg / 'bin', gcc.parent, rustc.parent, os.environ['PATH']]))
    env = dict(os.environ, PATH=path, TMP=str(OUT), TEMP=str(OUT), TMPDIR=str(OUT))

    def run(*cmd):
        subprocess.run(cmd, check=True, env=env, cwd=OUT)

    archive = OUT / 'pinned.zip'
    run('git', '-C', args.lib.resolve(), '-c', 'core.autocrlf=false', 'archive', '--format=zip',
        f'--output={archive}', PIN, 'seedworks', 'eventbus', 'serialization', 'crosscutting', 'postgres', 'testing')
    with zipfile.ZipFile(archive) as z:
        z.extractall(OUT / 'pinned')
    run(gcc, '-O2', '-Werror', '-Wall', '-Wextra', '-I', pg / 'include', '-c', 'pinned/postgres/pq.c', '-o', 'pq.o')
    run(gcc, '-O2', '-Werror', '-Wall', '-Wextra', '-I', pg / 'include', '-c', ROOT / 'src/Messages.Api/jwt.c', '-o', 'jwt.o')

    def compile_crate(name, directory, source, deps, kind='lib'):
        folder = OUT / name
        folder.mkdir(exist_ok=True)
        for path in directory.rglob('*.rt'):
            target = folder / path.relative_to(directory).with_suffix('.rs')
            target.parent.mkdir(exist_ok=True, parents=True)
            data = path.read_text('utf-8').replace('#![dialect(Rust)]', '')
            if name == 'dtf_postgres' and path.name == 'lib.rt':
                data = foreign_abi(data)
            if name == 'messages_jwt' and path.name == 'jwt.rt':
                data = foreign_abi(data, 1)
            target.write_text(data, 'utf-8')
        cmd = [rustc, '--edition=2021', '-Dwarnings', '--crate-name', name, folder / source, '-L', OUT]
        for dep in deps.split():
            cmd.extend(['--extern', f'{dep}=lib{dep}.rlib'])
        if kind == 'lib':
            run(*cmd, '--crate-type=rlib')
        else:
            opts = ['--test'] if kind == 'test' else []
            exe = OUT / (name + ('_tests' if opts else '') + '.exe')
            if 'dtf_postgres' in deps:
                opts.extend(['-C', 'link-arg=pq.o', '-C', f'link-arg={pg / "bin/libpq.dll"}', '-C', 'link-arg=-lmsvcrt'])
            if name == 'messages_jwt' or 'messages_jwt' in deps:
                opts.extend(['-C', 'link-arg=jwt.o', '-C', f'link-arg={pg / "bin/libcrypto-3-x64.dll"}'])
            run(*cmd, *opts, '-o', exe)
            if kind == 'test':
                run(exe)

    for lib, deps in [('seedworks', ''), ('serialization', 'dtf_seedworks'), ('eventbus', 'dtf_seedworks'),
                      ('crosscutting', 'dtf_seedworks'), ('testing', 'dtf_seedworks'),
                      ('postgres', 'dtf_seedworks dtf_serialization dtf_crosscutting')]:
        compile_crate('dtf_' + lib, OUT / 'pinned' / lib / 'src', 'lib.rs', deps)
    compile_crate('messages_http', ROOT / 'src/Messages.Api', 'http.rs', '')
    compile_crate('messages_http', ROOT / 'src/Messages.Api', 'http.rs', '', 'test')
    for kind in ('lib', 'test'):
        compile_crate('messages_jwt', ROOT / 'src/Messages.Api', 'jwt.rs', 'dtf_serialization', kind)
    for layer, crate, deps in [
        ('Domain', 'domain', 'dtf_seedworks'),
        ('Storage', 'codec', 'dtf_seedworks dtf_serialization messages_domain'),
        ('InternalContracts', 'internal_contracts', 'dtf_seedworks'),
        ('DomainServices', 'domain_services', 'dtf_seedworks dtf_eventbus messages_domain messages_internal_contracts'),
        ('Application', 'application', 'dtf_seedworks dtf_eventbus messages_domain messages_domain_services messages_internal_contracts'),
        ('Storage', 'storage', 'dtf_seedworks dtf_serialization dtf_postgres messages_domain messages_codec'),
        ('Api', 'api', 'dtf_seedworks dtf_eventbus dtf_serialization dtf_postgres messages_http messages_jwt messages_domain messages_internal_contracts messages_application messages_storage'),
        ('Domain.Tests', 'domain_tests', 'dtf_seedworks dtf_serialization messages_domain messages_codec'),
        ('IntegrationTests', 'integration_tests', 'dtf_seedworks dtf_eventbus dtf_testing messages_domain messages_domain_services messages_internal_contracts'),
    ]:
        folder = ROOT / 'src' / ('Messages.' + layer)
        source = {'api': 'main.rs', 'codec': 'codec.rs'}.get(crate, 'lib.rs')
        kind = 'test' if layer.endswith('Tests') else ('bin' if layer == 'Api' else 'lib')
        compile_crate('messages_' + crate, folder, source, deps, kind)
        if crate == 'storage':
            compile_crate('messages_' + crate, folder, source, deps, 'test')
    print('rustc preflight only:', OUT / 'messages_api.exe', flush=True)


if __name__ == '__main__':
    main()
