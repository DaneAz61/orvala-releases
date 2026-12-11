"""Check the distribution repository's exact Apple Silicon release draft. Only short results reach CI logs."""
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(os.environ['RUNNER_TEMP'])/'distribution-check'
REPO = 'DaneAz61/orvala-releases'
TAG = 'v1.1.2'
BOOT = 'Instalar-Orvala-Mac.zip'
BOOT_SHA = 'abe5c3bd9518a126b25a7599d7d56e1a958edf500b2d21a3c876fa38292dfde2'
GAME_SHA = '358b997812f57cc1826dc1b64e0d4745d413dec8d830d2bd5c4d7d4bf7af0e82'
PARTS = [f'Orvala-Mac-arm64-1.1.2.zip.part{index:02}' for index in range(1,14)]


def require(value, message):
    if not value:
        raise RuntimeError(message)


def run(argv, stage, **kwargs):
    result = subprocess.run(list(map(str,argv)), stdout=subprocess.PIPE,stderr=subprocess.PIPE,**kwargs)
    require(result.returncode == 0,stage)
    return result.stdout


def fetch():
    ROOT.mkdir()
    deadline=time.monotonic()+480
    while True:
        raw=run(['gh','release','view',TAG,'--repo',REPO,'--json','databaseId,tagName,isDraft,assets'],'release lookup')
        info=json.loads(raw)
        require(info['databaseId']==478733682 and info['tagName']==TAG and info['isDraft'],'draft identity')
        assets={item['name']:item for item in info['assets']}
        if all(name in assets and assets[name]['state'].lower()=='uploaded' for name in [BOOT,*PARTS]): break
        require(time.monotonic()<deadline,'expected draft assets')
        time.sleep(15)
    require(sum(assets[name]['size'] for name in PARTS)==8522272613,'game size')
    require(shutil.disk_usage(ROOT).free > 2*8522272613+1024**3,'disk space')
    run(['gh','release','download',TAG,'--repo',REPO,'--dir',ROOT,'--pattern',BOOT,'--pattern','Orvala-Mac-arm64-1.1.2.zip.part*'],'download')
    game=hashlib.sha256()
    parts=[]
    for name in [BOOT,*PARTS]:
        p=ROOT/name
        require(p.is_file() and not p.is_symlink() and p.stat().st_size==assets[name]['size'],'asset size')
        digest=hashlib.sha256()
        with p.open('rb') as stream:
            for block in iter(lambda:stream.read(4*1024**2),b''):
                digest.update(block)
                if name!=BOOT: game.update(block)
        require('sha256:'+digest.hexdigest()==assets[name]['digest'],'asset digest')
        if name==BOOT: require(digest.hexdigest()==BOOT_SHA,'installer SHA-256')
        else: parts.append({'url':f'https://github.com/{REPO}/releases/download/{TAG}/{name}',
                            'size':p.stat().st_size,'sha256':digest.hexdigest()})
    require(game.hexdigest()==GAME_SHA,'complete game SHA-256')
    # Run the actual installer's validated extraction procedure with this independently authenticated inventory.
    stage=ROOT/'parts'; stage.mkdir()
    manifest={'version':'1.1.2','platform':'macos-arm64','application':'Orvala.app','minimum_macos':'13.0',
              'status':'beta','notarized':True,'size':8522272613,'sha256':GAME_SHA,'parts':parts}
    (stage/'manifest.json').write_text(json.dumps(manifest),encoding='utf-8')
    for index,name in enumerate(PARTS,1): (ROOT/name).rename(stage/f'part-{index}')
    print('VERIFIED_DOWNLOADS installer=1 parts=13 game_bytes=8522272613')


def trust(app):
    run(['/usr/bin/codesign','--verify','--deep','--strict',app],'codesign')
    run(['/usr/bin/xcrun','stapler','validate',app],'stapler')
    result=subprocess.run(['/usr/sbin/spctl','--assess','--type','execute','--verbose=4',str(app)],capture_output=True)
    require(result.returncode==0 and b'Notarized Developer ID' in result.stdout+result.stderr,'Gatekeeper')


def verify():
    require(platform.system()=='Darwin' and platform.machine()=='arm64','macOS Apple Silicon')
    launcher=ROOT/'bootstrap'; game=ROOT/'game'; launcher.mkdir(); game.mkdir()
    run(['/usr/bin/ditto','-x','-k',ROOT/BOOT,launcher],'unpack installer')
    trust(launcher/'Orvala.app')
    validator=launcher/'Orvala.app/Contents/Resources/validate.js'
    require(validator.is_file() and not validator.is_symlink(),'installer validation resource')
    stage=ROOT/'parts'
    def validate(*args):
        return run(['/usr/bin/osascript','-l','JavaScript',validator,*args],'installer '+str(args[0]),timeout=180)
    validate('manifest',stage/'manifest.json','')
    table=stage/'archive.tsv'; table.write_bytes(validate('parts',stage))
    # BSD tar may stop at the central directory; keep consuming the authenticated ZIP stream until EOF.
    consumer=subprocess.Popen(['/bin/sh','-c','/usr/bin/tar -xpf - --no-same-owner -C "$1"; r=$?; /bin/cat >/dev/null; exit "$r"','extract',str(game)],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for index in range(1,len(PARTS)+1):
            with (stage/f'part-{index}').open('rb') as data: shutil.copyfileobj(data,consumer.stdin,4*1024**2)
        consumer.stdin.close(); require(consumer.wait(timeout=180)==0,'unpack game')
    finally:
        if consumer.poll() is None: consumer.kill(); consumer.wait()
    app=game/'Orvala.app'
    meta=plistlib.loads((app/'Contents/Info.plist').read_bytes())
    executable=app/'Contents/MacOS'/meta['CFBundleExecutable']
    before=bool(executable.stat().st_mode&0o111)
    validate('permissions',table,game)
    validate('extracted',table,game)
    require(os.access(executable,os.X_OK),'restored executable permission')
    print('INSTALLER_EXTRACTION',json.dumps({'executable_before_permissions':before,'executable_after_permissions':True}),flush=True)
    trust(app)
    require(meta['CFBundleShortVersionString']=='1.1.2' and meta['LSMinimumSystemVersion']=='13.0','game metadata')
    helper=ROOT/'check-window'; log=ROOT/'game.log'
    run(['xcrun','swiftc',Path(__file__).with_suffix('.swift'),'-o',helper],'compile window check')
    safe={k:v for k,v in os.environ.items() if k in {'HOME','TMPDIR','PATH','LANG','LC_ALL','USER','LOGNAME',
          'SECURITYSESSIONID','COMMAND_MODE','SHELL','DISPLAY','TERM_PROGRAM'} or k.startswith(('XPC_','__CF','LC_'))}
    proc=subprocess.run([str(helper),str(app),str(log)],capture_output=True,timeout=150,env=safe)
    fields=r'(NORMAL_GUI_RUNNING frontmost=(true|false)|NORMAL_[A-Z_]+|APP_WAS_NOT_RUNNING|LAUNCH_SERVICES_OPEN_FAILED|WORKSPACE_DIAGNOSTIC domain=[a-zA-Z.0-9]+ code=-?\d+|WORKSPACE_STATE (callback_timeout|missing_application|identity_mismatch has_url=(true|false) bundle_id_match=(true|false))|OPEN_DIAGNOSTIC code=-?\d+|LAUNCH_METHOD (workspace|open|bundle-executable)|APPKIT_QUIT_REQUEST (true|false)|QUIT_OBSERVATION phase=(appkit|window-close|command-q|control) kernel=(alive|gone|zombie|unknown) appkit=(true|false) roster=(true|false)|QUIT_ACTION (window-close|command-q)=(true|false)|QUIT_METHOD (appkit|window-close|command-q))'
    status=[line for line in proc.stdout.decode(errors='replace').splitlines() if re.fullmatch(fields,line)]
    print('WINDOW_CHECK',*status,flush=True)
    require(log.is_file() and log.stat().st_size<8*1024**2,'engine log')
    text=log.read_text(errors='replace')
    errors=re.findall(r'^\s*(?:ERROR|SCRIPT ERROR|SHADER ERROR):|Unhandled exception',text,re.MULTILINE)
    print('ENGINE_OBSERVATION',json.dumps({'renderer': 'OpenGL API' in text,'entrance':'Main.tscn' in text,
          'engine_errors':len(errors),'resource_warning':'resources still in use' in text,
          'audio_warning':'AudioStreamWAV' in text and 'Resource still in use' in text}),flush=True)
    require(proc.returncode==0 and 'NORMAL_GUI_QUIT_CONFIRMED' in status and any(s.startswith('APPKIT_QUIT_REQUEST ') for s in status),'normal launch and quit')
    method=next(s.split()[-1] for s in status if s.startswith('LAUNCH_METHOD '))
    quit_method=next(s.split()[-1] for s in status if s.startswith('QUIT_METHOD '))
    require('OpenGL API' in text and 'Main.tscn' in text,'rendered game entrance')
    require(not errors,'engine or shutdown errors')
    print('MAC_RELEASE_VERIFIED',json.dumps({'version':'1.1.2','arch':'arm64','macOS':platform.mac_ver()[0],
          'installer_gatekeeper':True,'game_gatekeeper':True,'tickets_stapled':True,'installer_extraction_verified':True,
          'executable_before_permissions':before,'normal_launch':True,'launch_method':method,'normal_quit':True,'quit_method':quit_method,'engine_errors':0}))


if __name__=='__main__':
    try:
        {'fetch':fetch,'verify':verify}[sys.argv[1]]()
    except RuntimeError as exc:
        raise SystemExit('Failed check: '+str(exc)) from None
    except Exception as exc:
        raise SystemExit('Failed check: '+type(exc).__name__) from None
