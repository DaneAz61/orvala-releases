"""Monta um catálogo de teste exclusivamente a partir dos digests de distribuição."""
import hashlib
import json
from pathlib import Path

here=Path(__file__).resolve().parent
receipt=json.loads((here/'hashes-distribuicao.json').read_text('utf8'))
version=receipt['to']
prefix=f'https://github.com/DaneAz61/orvala-releases/releases/download/v{version}/'
parts=[{'url':prefix+f'Orvala-Mac-arm64-{version}.zip.part{i:02d}','size':size,'sha256':sha} for i,(size,sha) in enumerate(receipt['parts'],1)]
delta={'from':receipt['from'],'format':'orvala-1','size':receipt['patch_size'],'expanded_size':receipt['expanded_size'],
       'sha256':receipt['patch_sha256'],'url':prefix+f'Orvala-macos-arm64-{receipt["from"]}-para-{version}.ovdelta'}
manifest={'version':version,'platform':'macos-arm64','application':'Orvala.app','minimum_macos':'13.0','status':'beta',
          'notarized':True,'size':sum(item['size'] for item in parts),'sha256':receipt['zip_sha256'],'parts':parts,
          'launcher_updates':1,'launcher_sha256':receipt['launcher_sha256'],'deltas':[delta]}
content=(json.dumps(manifest,indent=2,ensure_ascii=False)+'\n').encode('utf8')
assert hashlib.sha256(content).hexdigest()==receipt['catalog_sha256']
(here/'manifesto-1.1.2.json').write_bytes(content)
print('Catálogo de QA conferido',receipt['catalog_sha256'])
