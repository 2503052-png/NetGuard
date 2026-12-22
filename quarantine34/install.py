"""Upgrade the known v0.31 console with prebuilt UI assets and a reversible overlay."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

BASE = Path(__file__).resolve().parent
DEST = BASE.parent/'frontend'/'console31'
BACKUP = BASE.parent/'.netguard-before34'
UNIT = 'netguard-console32.service'
FILES = json.loads((BASE/'original.json').read_text())


def digest(p):
    if p.is_symlink():
        raise ValueError(f'Unexpected symbolic link at {p}')
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None


def copy(src,dest):
    with tempfile.NamedTemporaryFile(dir=dest.parent,delete=False) as out:
        out.write(src.read_bytes())
    os.replace(out.name,dest)


def restart():
    subprocess.run(['systemctl','--user','restart',UNIT],check=True,timeout=40)
    client=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(35):
        try:
            with client.open('http://127.0.0.1:8088/app.js',timeout=2) as f:
                if hashlib.sha256(f.read()).hexdigest()==digest(DEST/'dist/app.js'):
                    return
        except OSError:
            pass
        time.sleep(1)
    raise RuntimeError('Could not confirm the restarted console.')


def restore():
    for name,old in FILES.items():
        if old and digest(BACKUP/name)!=old:
            raise ValueError('Backup verification failed.')
    for name,old in FILES.items():
        if old:
            copy(BACKUP/name,DEST/name)
        else:
            (DEST/name).unlink(missing_ok=True)
    restart()
    print('Original console restored. The backup has been retained.')


def change(rollback):
    if not (DEST/'auth.py').is_file() or DEST.is_symlink() or (DEST/'dist').is_symlink() or BACKUP.is_symlink():
        raise ValueError('Expected the original frontend/console31 installation.')
    changed=[n for n in FILES if digest(DEST/n)!=digest(BASE/'console'/n)]
    if rollback:
        if not BACKUP.is_dir() or any(digest(DEST/n)!=FILES[n] for n in changed):
            raise ValueError('Missing backup or newer local edits. No rollback performed.')
        restore()
        return
    if not changed:
        print('Quarantine console already installed.')
        return
    for name,old in FILES.items():
        if digest(DEST/name)!=old:
            raise ValueError(f'Local file differs from the v0.31 release. Preserved {DEST/name}')
    if not BACKUP.exists():
        with tempfile.TemporaryDirectory(dir=BASE.parent) as folder:
            stage=Path(folder)/'backup'
            for name,old in FILES.items():
                if old:
                    (stage/name).parent.mkdir(parents=True,exist_ok=True)
                    shutil.copy2(DEST/name,stage/name)
            stage.rename(BACKUP)
    if any(old and digest(BACKUP/n)!=old for n,old in FILES.items()):
        raise ValueError('Existing backup differs. Console left unchanged.')
    try:
        for name in FILES:
            copy(BASE/'console'/name,DEST/name)
        restart()
    except BaseException:
        print('Upgrade interrupted. Restoring previous files.')
        restore()
        raise
    print('Quarantine installed. Sign back into the console.')


if __name__=='__main__':
    if os.getuid()==0 or sys.argv[1:] not in ([],['--rollback']):
        sys.exit('Run python quarantine34/install.py as ubuntu. Use --rollback to restore.')
    subprocess.run(['systemctl','--user','is-active','--quiet',UNIT],check=True)
    if len(sys.argv)==1:
        subprocess.run([sys.executable,str(BASE/'test_quarantine.py')],check=True)
        for f in [BASE/'worker.py',*list((BASE/'console').glob('*.py'))]:
            compile(f.read_bytes(),str(f),'exec')
    change(len(sys.argv)>1)
