"""Aplica no APFS a atualização oficial da base Mac 1.1.1 com o launcher de entrega."""
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import shutil
import subprocess
import sys
from zipfile import ZipFile

sys.path.insert(0, str(Path('deployment/build-macos').resolve()))
import cloud_release as packages

base_sha = 'b16140de3d804827dd12c5f2232fca39b13938d99cdb3cdedc586c5f89d1c385'
game_sha = '2221e47263cf1b90ede1d93e1b63a86169f70e9fbfda0bad932036ac3e8bd5ad'
launcher_sha = 'abe5c3bd9518a126b25a7599d7d56e1a958edf500b2d21a3c876fa38292dfde2'
root = Path(os.environ['RUNNER_TEMP']) / 'orvala-replay'
root.mkdir()
device = subprocess.check_output(['/bin/df', '-P', str(root)], text=True).splitlines()[-1].split()[0]
volume = plistlib.loads(subprocess.check_output(['/usr/sbin/diskutil', 'info', '-plist', device]))
assert volume.get('FilesystemType', '').lower() == 'apfs' and platform.machine() == 'arm64'

def space(required, operation):
    free = shutil.disk_usage(root).free
    print(f'{operation}: {free} bytes livres, {required} necessários', flush=True)
    if free < required:
        raise RuntimeError(f'Espaço insuficiente para {operation}')

def catalog(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))

previous = catalog(Path(os.environ['RUNNER_TEMP']) / 'download/base.json')
assert previous['version'] == '1.1.1' and previous['sha256'] == base_sha and len(previous['parts']) == 12
final_path = Path('.github/qa-mac/manifesto-1.1.2.json').resolve()
final = catalog(final_path)
assert final['status'] == 'beta' and final['notarized'] is True and final['version'] == '1.1.2'
delta, = [item for item in final['deltas'] if item['from'] == '1.1.1']
patch_name = 'Orvala-macos-arm64-1.1.1-para-1.1.2.ovdelta'
assert delta['url'] == 'https://github.com/DaneAz61/orvala-releases/releases/download/v1.1.2/' + patch_name
downloads = Path(os.environ['RUNNER_TEMP']) / 'download'
patch, launcher_zip = downloads / patch_name, downloads / 'Instalar-Orvala-Mac.zip'
assert packages.sha256_file(launcher_zip) == launcher_sha == final['launcher_sha256']
assert patch.stat().st_size == delta['size'] and packages.sha256_file(patch) == delta['sha256']
launcher = packages.extract_bootstrap(launcher_zip, root / 'launcher')
receipt = dict(macos=platform.mac_ver()[0], arquitetura=platform.machine(), filesystem='APFS')
packages.trust(launcher, prefix='inicializador', evidence=receipt)
executable = launcher / 'Contents/MacOS/OrvalaDelta'
requirement = f'-R=anchor apple generic and certificate leaf[subject.OU] = "{packages.TEAM_ID}" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
subprocess.run(['/usr/bin/codesign', '--verify', '--strict', '--verbose=2', requirement, str(executable)], check=True)
signed = subprocess.run(['/usr/bin/codesign', '--display', '--verbose=4', str(executable)], check=True, capture_output=True, text=True).stderr
assert 'TeamIdentifier=' + packages.TEAM_ID in signed
receipt['orvala_delta'] = dict(arquivo='Contents/MacOS/OrvalaDelta', sha256=packages.sha256_file(executable),
                               time=packages.TEAM_ID, assinatura_verificada=True)
validator = launcher / 'Contents/Resources/validate.js'
selected = packages.jxa(validator, 'manifest', final_path, '1.1.1').splitlines()[0].split('\t')
assert selected[0:4] == ['1.1.2', str(final['size']), final['sha256'], 'true'] and selected[5]=='beta'
assert selected[-4:] == [delta['url'], str(delta['size']), delta['sha256'], str(delta['expanded_size'])]
receipt['selecao_jxa'] = dict(de='1.1.1', para=selected[0], sha256=selected[-2], url=selected[-4], expanded_size=int(selected[-1]))

archive = root / '1.1.1.zip'
whole = hashlib.sha256()
space(previous['size'] + max(part['size'] for part in previous['parts']), 'Montar a base')
with archive.open('xb') as out:
    for number, part in enumerate(previous['parts'], 1):
        url = f'https://github.com/DaneAz61/orvala-releases/releases/download/v1.1.1/Orvala-Mac-arm64-1.1.1.zip.part{number:02d}'
        assert url == part['url']
        chunk = root / 'parte'
        subprocess.run(['curl', '--fail', '--location', '--silent', '--show-error', '--retry', '3', url, '-o', str(chunk)], check=True)
        assert chunk.stat().st_size == part['size'] and packages.sha256_file(chunk) == part['sha256']
        with chunk.open('rb') as data:
            for section in iter(lambda: data.read(4 * 1024**2), b''):
                whole.update(section)
                out.write(section)
        chunk.unlink()
        print(f'Base 1.1.1: parte {number}/{len(previous["parts"])} verificada', flush=True)
assert whole.hexdigest() == base_sha and archive.stat().st_size == previous['size']
base, target = root / 'base', root / 'reconstruido'
base.mkdir()
target.mkdir()
with ZipFile(archive) as contents:
    space(sum(entry.file_size for entry in contents.infolist()), 'Extrair o aplicativo 1.1.1')
packages.stream_extract([archive], base)
archive.unlink()
base_pck = base / 'Orvala.app/Contents/Resources/Orvala.pck'
assert packages.sha256_file(base_pck) == '3ee0ea17016926fba7ea82838f541d94a9653ba10270c3a54672fee679f2739b'
space(delta['expanded_size'], 'Reconstruir o aplicativo 1.1.2')
subprocess.run([str(executable), str(patch), str(base), str(target), '1.1.1', '1.1.2', str(delta['expanded_size'])], check=True)
app = target / 'Orvala.app'
info = plistlib.loads((app / 'Contents/Info.plist').read_bytes())
assert info['CFBundleShortVersionString'] == '1.1.2'
assert packages.sha256_file(app / 'Contents/Resources/Orvala.pck') == game_sha
files = [p for p in target.rglob('*') if p.is_file()]
assert sum(p.stat().st_size for p in files) == delta['expanded_size']
packages.trust(app, prefix='jogo_reconstruido', evidence=receipt)
receipt.update(de='1.1.1', para='1.1.2', canal='beta', base_sha256=base_sha, delta=delta,
               pck_sha256=game_sha, arquivos=len(files), launcher_sha256=launcher_sha,
               ticket_stapled_sha256=packages.sha256_file(app / 'Contents/CodeResources'),
               recursos_codesign_sha256=packages.sha256_file(app / 'Contents/_CodeSignature/CodeResources'),
               manifesto_sha256=packages.sha256_file(final_path))
(root / 'resultado.json').write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
print('DELTA_REAL_MAC_APROVADO', len(files), delta['size'], flush=True)
