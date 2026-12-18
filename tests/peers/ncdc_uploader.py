"""An unmodified ncdc uploader joined to a local rendezvous hub fixture."""
import asyncio
import json
import os
import pathlib
import re
import sys
import tempfile

import pexpect

BIND_COLLISION = re.compile(r'Error binding to (?:TCP|UDP)4 127\.0\.0\.1:\d+, Address already in use\.')

async def run_uploader(adc: bool) -> bool:
 """Serve one uploader session, returning False if its listen port was taken."""
 ready=asyncio.get_running_loop().create_future()
 cid='A'*39
 token='NetGetToken'
 async def hub(r,w):
  try:
   if adc:
    w.write(b'ISUP ADBASE ADTIGR\nISID BBBB\nIINF NIIndependent\n');await w.drain()
    while True:
     b=await r.readline()
     if not b:break
     if b.startswith(b'BINF BBBB'):
      w.write(b+f'BINF CCCC ID{cid} NINetGet SS0 SF0 SL1\nDRCM CCCC BBBB ADC/1.0 {token}\n'.encode());await w.drain()
     if b.startswith(b'DCTM ') and not ready.done():
      _, _, _, _, listen_port, _ = b.split()
      ready.set_result(int(listen_port))
   else:
    w.write(b'$Lock EXTENDEDPROTOCOLABCABCABCABCABCABC Pk=Fixture|');await w.drain()
    while True:
     b=await r.readuntil(b'|')
     if b.startswith(b'$ValidateNick '):w.write(b'$Hello Independent|$HubName Fixture|');await w.drain()
     if b.startswith(b'$MyINFO') or b.startswith(b'$GetNickList'):
      w.write(b'$NickList Independent$$NetGetClient$$|$MyINFO $ALL NetGetClient NetGet<V:1,M:P,H:1/0/0,S:1>$ $DSL\x01$$0$|$RevConnectToMe NetGetClient Independent|');await w.drain()
     if b.startswith(b'$ConnectToMe ') and not ready.done():
      _, _, endpoint = b.rstrip(b'|').split()
      ready.set_result(int(endpoint.rsplit(b':', 1)[1]))
  except (asyncio.IncompleteReadError,ConnectionError):pass
  finally:w.close()
 with tempfile.TemporaryDirectory(prefix='netget-ncdc-up-') as directory:
  d=pathlib.Path(directory);(d/'data').mkdir();(d/'data'/'hello.txt').write_text('Hello')
  srv=await asyncio.start_server(hub,'127.0.0.1',0);port=srv.sockets[0].getsockname()[1]
  p = pexpect.spawn(
   os.environ['NETGET_NCDC'],
   ['--session-dir='+str(d/'session'), '--no-autoconnect'],
   env=dict(os.environ, TERM='xterm', LC_ALL='C'),
   encoding='utf-8',
   timeout=1,
  )
  async def pump():
   while p.isalive():
    try:p.read_nonblocking(65536,timeout=.01)
    except pexpect.TIMEOUT:pass
    except pexpect.EOF:break
    await asyncio.sleep(.02)
  drain=asyncio.create_task(pump())
  try:
   # ncdc chooses its listen port and reports it to the hub. It chooses a random
   # number at startup, so a port already taken by another process can still fail.
   for cmd in (
    '/set log_debug true',
    '/set nick Independent',
    '/set active true',
    '/set active_port 0',
    '/set active_ip 127.0.0.1',
    '/set local_address 127.0.0.1',
    '/set tls_policy disabled',
    f'/share share {d}/data',
    f'/open test {"adc" if adc else "dchub"}://127.0.0.1:{port}/',
   ):
    p.sendline(cmd)
    await asyncio.sleep(.08)
   try:
    listen_port=await asyncio.wait_for(ready,8)
   except asyncio.TimeoutError:
    log=d/'session'/'logs'/'main.log'
    if log.is_file() and BIND_COLLISION.search(log.read_text(errors='replace')):
     return False
    raise
   await asyncio.sleep(2);p.sendline('/refresh');await asyncio.sleep(5)
   print(json.dumps({'port':listen_port,'cid':cid,'token':token}),flush=True)
   await asyncio.to_thread(sys.stdin.readline);p.sendline('/quit');await asyncio.sleep(.1)
   return True
  finally:p.close(force=True);drain.cancel();srv.close();await srv.wait_closed();print((d/'session'/'stderr.log').read_text(errors='replace'),file=sys.stderr);print('LOGS',[(f.name,f.read_text()) for f in (d/'session'/'logs').glob('*.log')],file=sys.stderr)

async def main():
 adc=os.environ.get('NETGET_UPLOAD_MODE')=='adc'
 for _ in range(3):
  if await run_uploader(adc):
   return
 raise RuntimeError('ncdc could not bind its loopback listener after 3 attempts')

asyncio.run(main())
