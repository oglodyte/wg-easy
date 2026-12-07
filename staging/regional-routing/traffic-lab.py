"""Execute in a disposable reference/candidate container's network namespace on staging."""
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import select
import threading
import struct
import subprocess
import sys
import time

import bench as b  # pinned Phase 0 harness, supplied beside this file

D = Path(__file__).resolve().parent
AX = '91.210.154.1'
RUSSIA = '217.199.254.1'
WAN = '10.239.4.1'
PRIMARY = '10.239.5.1'
BACKUP = '10.239.8.1'
MAX_REFRESH_GAP_SECONDS = 4.0

def drive(name, mode, previous, target='none', deny_native=False):
    result=subprocess.run(['docker','exec','-e','DEBUG=','-e',f'REGIONAL_LAB_DENY_NFT={int(deny_native)}',name,'node','/tmp/traffic-driver.mjs',mode,previous,target],capture_output=True,text=True)
    if result.returncode:
        # Peer configuration is private. Print only the error class/message from our safe probe.
        lines=[l for l in result.stderr.splitlines() if l.startswith(('Error:','TypeError:','AssertionError'))]
        raise RuntimeError(f'{mode} {previous} to {target} exited {result.returncode}: {lines[:1]}')
    print(result.stdout.strip(),flush=True)

def observe(remote,source,timeout=.12,port=0):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind((source,port))
        sock.settimeout(timeout)
        try:
            data=os.urandom(12)
            sock.sendto(data,(remote,b.UDP))
            reply,_=sock.recvfrom(100)
            if reply[4:]!=data: raise RuntimeError('Incorrect echo payload')
            return socket.inet_ntoa(reply[:4])
        except (TimeoutError, ConnectionRefusedError): return None

def accept_bulk(listener):
    while True:
        connection, peer = listener.accept()
        with connection:
            connection.sendall(socket.inet_aton(peer[0]))
            while connection.recv(131072):
                pass

def sink(addresses):
    sockets=[]
    for addr in addresses:
        sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        sock.setsockopt(socket.IPPROTO_IP,8,1)  # Linux IP_PKTINFO
        sock.bind((addr,b.UDP));sockets.append(sock)
        listener=socket.socket()
        listener.bind((addr,b.TCP))
        listener.listen(4)
        threading.Thread(target=accept_bulk,args=(listener,),daemon=True).start()
    while True:
        for sock in select.select(sockets,[],[])[0]:
            data,anc,_,peer=sock.recvmsg(2048,socket.CMSG_SPACE(12))
            iface=next(socket.if_indextoname(struct.unpack_from('=I',v)[0]) for lvl,kind,v in anc if lvl==socket.IPPROTO_IP and kind==8)
            dest=sock.getsockname()[0]
            if dest != WAN and peer[0] not in {WAN,PRIMARY,BACKUP}:
                record=dict(sinkUnexpectedSource=peer[0],destination=dest,ingress=iface,port=peer[1])
                print(json.dumps(record),flush=True)
                with (D/'unexpected.jsonl').open('a') as out: out.write(json.dumps(record)+'\n')
            try:
                sock.sendto(socket.inet_aton(peer[0])+data,peer)
            except OSError as exc:
                print(json.dumps(dict(replyError=exc.errno,source=peer[0],destination=dest)),flush=True)

def watch(path,remote,src):
    with open(path,'w',buffering=1) as out:
        while True:
            t=time.monotonic(); value=observe(remote,src,.075)
            out.write(json.dumps([t,value])+'\n')
            time.sleep(.025)

def pathcheck(ns,remote,source,expected):
    actual=json.loads(b.cmd(sys.executable,__file__,'once',remote,source,ns=ns))
    if actual!=expected: raise RuntimeError(f'{remote} from {source}: observed {actual}, expected {expected}')

def backup_pair(ns):
    # Reuse the primary helper's peer creation. The backup initiates independently.
    b.awg_pair('awgb','ab',['10.239.7.1/30'],['10.239.7.2/30'],'10.239.7.2/32','10.239.7.1/32,10.239.2.0/29','10.239.9.1',51803,ns)
    b.ip('route','add','10.239.2.0/29','dev','ab',ns=ns)
    b.cmd('ping','-c','1','-W','2','10.239.7.1',ns=ns)

def lab_namespace(stack):
    # Keep the namespace alive for the entire test, including slower VM runs.
    # Closing the parent pipe on normal cleanup or process exit releases it.
    holder = subprocess.Popen(["unshare", "--net", "--", "cat"],
                              stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
    stack.callback(holder.wait, timeout=5)
    stack.callback(holder.stdin.close)
    parent = os.readlink("/proc/self/ns/net")
    for _ in range(100):
        if holder.poll() is not None:
            raise RuntimeError("Failed to create an isolated peer namespace")
        if os.readlink(f"/proc/{holder.pid}/ns/net") != parent:
            return ("/usr/bin/nsenter", "-t", str(holder.pid), "-n")
        time.sleep(.02)
    raise RuntimeError("Peer namespace readiness timed out")

def setup(stack):
    assert Path('/proc/self/ns/net').stat().st_ino!=Path('/proc/1/ns/net').stat().st_ino
    assert set(l['ifname'] for l in json.loads(b.ip('-j','link','show')))=={'lo'}
    m,e,f,s=[lab_namespace(stack) for _ in range(4)]
    for ns in (None,m,e,f,s):
        b.ip('link','set','lo','up',ns=ns)
        b.cmd('sysctl','-qw','net.ipv4.conf.all.rp_filter=0','net.ipv4.conf.default.rp_filter=0',ns=ns)
    for ns in (None,e,f): b.cmd('sysctl','-qw','net.ipv4.ip_forward=1',ns=ns)
    links=[('sml','msl','10.239.1.1','10.239.1.2',None,m),('sel','esl','10.239.3.1','10.239.3.2',None,e),('sbl','bsl','10.239.9.1','10.239.9.2',None,f),('ssink','ksl',WAN,'10.239.4.2',None,s),('esink','kel',PRIMARY,'10.239.5.2',e,s),('bsink','kbl',BACKUP,'10.239.8.2',f,s)]
    for a,z,la,ra,ln,rn in links: b.link(a,z,la+'/30',ra+'/30',ln,rn)
    b.awg_pair('awgm','am',['10.239.2.1/29'],[b.MEMBER+'/29',b.NONMEMBER+'/32'],b.MEMBER+'/32,'+b.NONMEMBER+'/32','0.0.0.0/0','10.239.1.1',51800,m)
    b.awg_pair('awge','ae',['10.239.6.1/30'],['10.239.6.2/30'],'10.239.6.2/32','10.239.6.1/32,10.239.2.0/29','10.239.3.1',51801,e)
    backup_pair(f)
    b.ip('route','add','default','dev','am','src',b.MEMBER,ns=m)
    b.ip('route','add','10.239.2.0/29','dev','ae',ns=e)
    b.ip('route','add','default','via','10.239.4.2')
    b.ip('route','add','default','via','10.239.5.2',ns=e)
    b.ip('route','add','default','via','10.239.8.2',ns=f)
    for dev,ns in [('ssink',None),('esink',e),('bsink',f)]: b.nat(dev,ns)
    addresses=[AX,RUSSIA,b.OUTSIDE,'2.56.24.1','109.234.8.1']
    for a in addresses: b.ip('addr','add',a+'/32','dev','lo',ns=s)
    proc=subprocess.Popen([*s,'--',sys.executable,__file__,'sink',*addresses])
    stack.callback(stop,proc)
    management=subprocess.Popen([sys.executable,__file__,'sink',WAN])
    stack.callback(stop,management)
    time.sleep(.3)
    for i in range(6):
        try:
            pathcheck(m,b.OUTSIDE,b.MEMBER,WAN); break
        except RuntimeError:
            if i==5: raise
            time.sleep(.1)
    return m,s,e,f

def stop(proc):
    proc.terminate();proc.wait(timeout=5)

gate_failures=[]

def monitor(ns,management,name,run,expected,origin_by_source=None):
    started=time.monotonic()
    with contextlib.ExitStack() as scope:
        chans=[]
        for index,(address,source,allowed) in enumerate([*expected,(WAN,'10.239.4.2',['10.239.4.2'])]):
            path=D/f'{name}-{index}.jsonl'
            origin=management if address==WAN else (origin_by_source or {}).get(source, ns)
            proc=subprocess.Popen([*origin,'--',sys.executable,__file__,'watch',str(path),address,source])
            scope.callback(stop,proc);chans.append((path,address,source,allowed))
        # Each independent sender must see the initial egress before a change.
        # A fixed startup sleep can silently omit the beginning of a slow refresh.
        deadline = time.monotonic() + 5
        for path, address, source, allowed in chans:
            while True:
                if path.exists():
                    lines = path.read_text().splitlines(keepends=True)
                    seen = [json.loads(line)[1] for line in lines if line.endswith('\n')]
                    if seen.count(allowed[0]) >= 2:
                        break
                if time.monotonic() >= deadline:
                    raise RuntimeError(f'Witness did not establish baseline for {address} from {source}')
                time.sleep(.025)
        run()
        time.sleep(.35)
    for path,addr,source,allowed in chans:
        seq=[json.loads(l) for l in path.read_text().splitlines()]
        successes=[(t,v) for t,v in seq if v is not None]
        assert len(successes)>=2
        unexpected={v for _,v in successes}-set(allowed)
        gaps=[(b[0]-a[0]) for a,b in zip(successes,successes[1:])]
        print(json.dumps(dict(scenario=name,address=addr,source=source,received=len(successes),timeouts=len(seq)-len(successes),observed=sorted({v for _,v in successes}),maxReplyGapMs=round(1000*max(gaps),1),elapsed=round(time.monotonic()-started,2))),flush=True)
        if unexpected: gate_failures.append('unexpected reply source '+addr)
        if len(allowed)==1 and len(successes)!=len(seq): gate_failures.append('unrelated timeout '+name+' '+source+' '+addr)
        if len(allowed)==2 and name.startswith(('add-ax','remove-ax','refresh-')) and max(gaps)>MAX_REFRESH_GAP_SECONDS:
            gate_failures.append('refresh gap '+name)

        if len(allowed)==2:
            dedup=[]
            for _,v in successes:
                if not dedup or dedup[-1]!=v: dedup.append(v)
            if dedup!=allowed: raise RuntimeError('Egress transition mismatch '+str(dedup))

def fixed_probe(ns, port):
    reply=b.cmd(sys.executable,__file__,'fixed',AX,b.MEMBER,str(port),ns=ns)
    return json.loads(reply)

def benchmark(name,reference=False):
    with contextlib.ExitStack() as stack:
        m,management,_,_=setup(stack)
        pid=int(b.cmd("docker","inspect","--format","{{.State.Pid}}",name).strip())
        rel=Path(f"/proc/{pid}/cgroup").read_text().strip().split("::",1)[1]
        cg=Path("/sys/fs/cgroup")/rel.lstrip("/")
        current="none"
        addresses=["2.56.24.1","109.234.8.1",RUSSIA,b.OUTSIDE]
        sequence = ["control"]*3 if reference else ["control","ru","control","ru","control","ru","control"]
        for target in sequence:
            if current!=target: drive(name,"apply",current,target)
            current=target
            memory=b.bytesamples(cg)
            def sample(*args):
                return json.loads(b.cmd(sys.executable,str(D/"bench.py"),*args,ns=m))
            latency=sample("lat","150",b.MEMBER,*addresses)
            nonmember=sample("lat","20",b.NONMEMBER,RUSSIA,b.OUTSIDE)
            bulk={addr:sample("bulk",addr,"1.35") for addr in (RUSSIA,b.OUTSIDE)}
            print(json.dumps(dict(policy=target,memoryBytes=dict(zip(["slab","kernel","anon","file"],memory)),peakBytes=int((cg/"memory.peak").read_text()),rttMicroseconds=latency,nonmember=nonmember,tcpMbps=bulk)),flush=True)

def diagnose(name):
    with contextlib.ExitStack() as stack:
        m,management,_,_=setup(stack)
        drive(name,'apply','none','both')
        # One source port per direction gives repeatable, independently primed UDP tuples.
        assert fixed_probe(m,41001)==PRIMARY
        denied=subprocess.run(['docker','exec','--user','65534:65534',name,'nft','-j','list','table','ip','wg_easy_regions'],capture_output=True)
        if denied.returncode==0 or b'permi' not in denied.stderr.lower():
            raise RuntimeError('Readback denial unavailable')
        after_denial = fixed_probe(m,41001)
        assert after_denial == PRIMARY
        print(json.dumps(dict(deniedObserverExit=denied.returncode,afterDeniedRead=after_denial)),flush=True)
        drive(name,'apply','both','ru')
        fixed = [fixed_probe(m, 41001) for _ in range(3)]
        fresh = fixed_probe(m, 41002)
        print(json.dumps(dict(removedAX=fixed, fresh=fresh)),flush=True)
        assert fixed == [WAN] * 3 and fresh == WAN
        assert fixed_probe(m,41003)==WAN
        drive(name,'apply','ru','both')
        fixed = [fixed_probe(m, 41003) for _ in range(3)]
        fresh = fixed_probe(m, 41004)
        print(json.dumps(dict(addedAX=fixed, fresh=fresh)),flush=True)
        assert fixed == [PRIMARY] * 3 and fresh == PRIMARY
        drive(name,'loss','both')
        pathcheck(m,AX,b.MEMBER,None)
        pathcheck(m,b.OUTSIDE,b.MEMBER,WAN)
        pathcheck(m,RUSSIA,b.NONMEMBER,WAN)
        drive(name,'restore','both')
        pathcheck(m,AX,b.MEMBER,PRIMARY)
        print(json.dumps(dict(classifierRemoved='affected closed',classifierRestored='primary exit')),flush=True)

def mixed_paths(name):
    with contextlib.ExitStack() as stack:
        member, management, primary, backup = setup(stack)
        drive(name, 'apply', 'none', 'control', deny_native=True)
        pathcheck(member, RUSSIA, b.MEMBER, PRIMARY)
        drive(name, 'apply', 'control', 'mixed')
        # Observe tunnel ingress on each exit before its independently managed SNAT.
        witnesses = [(primary, 'ae', AX, b.MEMBER), (backup, 'ab', RUSSIA, '10.239.7.1')]
        for ns, interface, destination, source in witnesses:
            b.cmd('iptables','-I','FORWARD','1','-i',interface,'-s',source,'-d',destination,'-p','udp','--dport',str(b.UDP),ns=ns)
        pathcheck(member, AX, b.MEMBER, PRIMARY)
        pathcheck(member, RUSSIA, b.MEMBER, BACKUP)
        pathcheck(member, AX, b.NONMEMBER, WAN)
        pathcheck(member, b.OUTSIDE, b.MEMBER, WAN)
        packets = []
        for ns, interface, destination, source in witnesses:
            saved=b.cmd('iptables-save','-c','-t','filter',ns=ns)
            rule = next(line for line in saved.splitlines() if '-A FORWARD ' in line and f'-s {source}/32 ' in line and f'-d {destination}/32 ' in line)
            count = int(rule.split(':',1)[0].lstrip('['))
            assert count > 0
            packets.append(count)
        drive(name, 'loss', 'mixed')
        pathcheck(member, AX, b.MEMBER, None)
        pathcheck(member, RUSSIA, b.MEMBER, BACKUP)
        pathcheck(member, AX, b.NONMEMBER, WAN)
        pathcheck(management, WAN, '10.239.4.2', '10.239.4.2')
        drive(name, 'restore', 'mixed')
        pathcheck(member, AX, b.MEMBER, PRIMARY)
        drive(name, 'apply', 'mixed', 'control')
        pathcheck(member, RUSSIA, b.MEMBER, PRIMARY)
        drive(name, 'apply', 'control', 'none', deny_native=True)
        pathcheck(member, RUSSIA, b.MEMBER, WAN)
        print(json.dumps(dict(mixedPaths='PASS', regionalInnerSource=b.MEMBER,
                              manualInnerSource='10.239.7.1', exitWitnessPackets=packets,
                              removedClassifierManualPath=BACKUP, manualOnlyWithoutNative=True)),flush=True)

def coordinator_traffic(name, prepared=False, persisted=False):
    assert Path('/proc/self/ns/net').stat().st_ino != Path('/proc/1/ns/net').stat().st_ino
    assert {row['ifname'] for row in json.loads(b.ip('-j','link','show'))} == {'lo'}
    with contextlib.ExitStack() as stack:
        member, outsider, management = [lab_namespace(stack) for _ in range(3)]
        assert name.startswith('wg-regional-proof-') and name.removeprefix('wg-regional-proof-').isalnum()
        # Use the packaged AWG parser for the exit's generated profile. Generic
        # members still use independent kernel WireGuard and its stock client.
        image = b.cmd('docker','inspect','--format','{{.Image}}',name).strip()
        assert image.startswith('sha256:') and len(image)==71 and all(c in '0123456789abcdef' for c in image[7:])
        client = b.cmd('docker','run','--detach','--rm','--network','none','--pull=never',
                       '--cap-add','NET_ADMIN','--read-only','--tmpfs','/run:rw,nosuid,nodev,size=1m',
                       '--no-healthcheck','--entrypoint','sleep',image,'600').strip()
        assert len(client)==64 and all(c in '0123456789abcdef' for c in client)
        stack.callback(b.cmd,'docker','stop','-t','1',client)
        pid = int(b.cmd('docker','inspect','--format','{{.State.Pid}}',client))
        assert pid>1
        exiting=('/usr/bin/nsenter','-t',str(pid),'-n')
        assert {row['ifname'] for row in json.loads(b.ip('-j','link','show',ns=exiting))}=={'lo'}
        for ns in (None, member, exiting, outsider, management):
            b.ip('link','set','lo','up',ns=ns)
            b.cmd('sysctl','-qw','net.ipv4.conf.all.rp_filter=0','net.ipv4.conf.default.rp_filter=0',ns=ns)
        for ns in (None,exiting):
            b.cmd('sysctl','-qw','net.ipv4.ip_forward=1',ns=ns)
        links = [
            ('sml','msl','10.239.1.1','10.239.1.2',None,member),
            ('sel','esl','10.239.3.1','10.239.3.2',None,exiting),
            ('snl','nsl','10.239.9.1','10.239.9.2',None,outsider),
            ('ssink','ksl',WAN,'10.239.4.2',None,management),
            ('esink','kel',PRIMARY,'10.239.5.2',exiting,management),
        ]
        for left,right,addr,other,source_ns,target_ns in links:
            b.link(left,right,addr+'/30',other+'/30',source_ns,target_ns)
        b.ip('route','add','default','via','10.239.4.2')
        b.ip('route','add','default','via','10.239.5.2',ns=exiting)
        b.nat('ssink',None)
        b.nat('esink',exiting)
        addresses = [AX,RUSSIA,b.OUTSIDE]
        for address in addresses:
            b.ip('addr','add',address+'/32','dev','lo',ns=management)
        for prefix,targets in (([*management,'--'],addresses),([],[WAN])):
            proc=subprocess.Popen([*prefix,sys.executable,__file__,'sink',*targets])
            stack.callback(stop,proc)
        controller=subprocess.Popen(
            ['docker','exec','-i','-e','DEBUG=','-e','WG_EASY_RUN_PRIVILEGED_TESTS=1',
             '-e',f'WG_EASY_REGIONAL_INACTIVE_TRIAL={int(prepared)}',
             '-e',f'WG_EASY_REGIONAL_STORAGE_PROOF={int(persisted)}',name,'node','/tmp/regional-application-probe.mjs','--regional-live'],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,bufsize=1)
        stack.callback(stop,controller)
        def event(field):
            for line in controller.stdout:
                try: row=json.loads(line)
                except ValueError: continue
                if row.get('applicationServiceProof')=='FAIL':
                    raise RuntimeError('Coordinator failed at '+str(row.get('stage')))
                if field in row: return row
            raise RuntimeError('Coordinator exited before '+field)
        ready=event('livePeersReady')
        root=ready['root']
        assert root.startswith('/tmp/wge-policy-application-') and root.removeprefix('/tmp/wge-policy-application-').isalnum()
        ips=ready['addresses']
        assert set(ips)=={'member','nonmember','exit'}
        for role, ns in [('member',member),('nonmember',outsider),('exit',exiting)]:
            address=str(ipaddress.IPv4Address(ips[role]))
            assert ipaddress.IPv4Address(address) in ipaddress.IPv4Network('10.72.0.0/16')
            # Only this fixture's generated profile travels through a private pipe.
            # Its contents never appear in command arguments, disk on the host, or logs.
            config=b.cmd('docker','exec',name,'awg-quick','strip',root+'/'+role+'.conf',secret=True)
            tool, kind = ('awg','amneziawg') if role=='exit' else ('wg','wireguard')
            b.ip('link','add','labpeer','type',kind,ns=ns)
            if role=='exit':
                b.cmd('docker','exec','-i',client,'sh','-ec',
                      'umask 077; cat > /run/labpeer.conf; awg setconf labpeer /run/labpeer.conf',
                      data=config,secret=True)
            else:
                b.cmd(tool,'setconf','labpeer','/dev/stdin',data=config,secret=True,ns=ns)
            del config
            b.ip('addr','add',address+'/32','dev','labpeer',ns=ns)
            b.ip('link','set','labpeer','mtu','1420','up',ns=ns)
            if role=='exit':
                for subnet in ('10.72.10.0/24','10.72.11.0/24'):
                    b.ip('route','add',subnet,'dev','labpeer',ns=ns)
                server='10.72.11.1'
            else:
                b.ip('route','add','default','dev','labpeer',ns=ns)
                server='10.72.10.1'
            b.cmd('ping','-c','1','-W','3',server,ns=ns)
        def reconcile(action):
            controller.stdin.write(action+'\n')
            controller.stdin.flush()
            if prepared and action in ('withdraw','restore'):
                staged=event('inactiveReady')
                before = PRIMARY if action=='withdraw' else WAN
                pathcheck(member,AX,ips['member'],before)
                pathcheck(member,RUSSIA,ips['member'],PRIMARY)
                pathcheck(outsider,RUSSIA,ips['nonmember'],WAN)
                pathcheck(management,WAN,'10.239.4.2','10.239.4.2')
                print(json.dumps(dict(**staged,priorEgress=before,preGuardWitnesses=4)),flush=True)
                controller.stdin.write('continue-prepared\n')
                controller.stdin.flush()
            result=event('liveAction')
            assert result['liveAction']==action and result['exitHealthInput']=='kernel-handshake'
            print(json.dumps(result),flush=True)
        reconcile('baseline')
        pathcheck(member,AX,ips['member'],PRIMARY)
        watchset=[(RUSSIA,ips['member'],[PRIMARY]),(b.OUTSIDE,ips['member'],[WAN]),(RUSSIA,ips['nonmember'],[WAN])]
        for index in range(3):
            for action,expected in [('withdraw',[PRIMARY,WAN]),('restore',[WAN,PRIMARY])]:
                monitor(member,management,f'refresh-coordinator-{action}-{index}',
                        lambda:reconcile(action), [(AX,ips['member'],expected),*watchset],
                        {ips['nonmember']:outsider})
        if prepared:
            controller.stdin.write('interrupt-prepared\n')
            controller.stdin.flush()
            event('inactiveBeforeRecovery')
            pathcheck(member,AX,ips['member'],PRIMARY)
            pathcheck(member,RUSSIA,ips['member'],PRIMARY)
            pathcheck(outsider,RUSSIA,ips['nonmember'],WAN)
            controller.stdin.write('recover-prepared\n')
            controller.stdin.flush()
            print(json.dumps(event('inactiveCrashRecovery')),flush=True)
            pathcheck(member,AX,ips['member'],PRIMARY)
        transfer=[]
        for iface in ('wg0','awg1'):
            lines=b.cmd('awg','show',iface,'transfer',secret=True).splitlines()
            values=[list(map(int,line.split()[1:])) for line in lines]
            assert values and all(min(pair)>0 for pair in values)
            transfer.append([sum(pair[i] for pair in values) for i in range(2)])
        print(json.dumps(dict(tunnelBytes=transfer)),flush=True)
        controller.stdin.write('finish\n')
        controller.stdin.close()
        assert controller.wait(timeout=30)==0
        if (D/'unexpected.jsonl').exists():
            gate_failures.append('unexpected source at sink')
        print(json.dumps(dict(coordinatorTraffic='FAIL' if gate_failures else 'PASS',
                              tunnelBytes=transfer,failedChecks=gate_failures)),flush=True)
        if gate_failures: raise RuntimeError('Full coordinator traffic gate failed')

def main(name):
    assert name.startswith('wg-regional-proof-') and name.removeprefix('wg-regional-proof-').isalnum()
    with contextlib.ExitStack() as stack:
        m,management,_,_=setup(stack)
        drive(name,'apply','none','ru')
        pathcheck(m,RUSSIA,b.MEMBER,PRIMARY);pathcheck(m,AX,b.MEMBER,WAN)
        watchset=[(RUSSIA,b.MEMBER,[PRIMARY]),(b.OUTSIDE,b.MEMBER,[WAN]),(RUSSIA,b.NONMEMBER,[WAN])]
        for i in range(3):
            monitor(m,management,'add-ax-'+str(i),lambda:drive(name,'apply','ru','both'),[(AX,b.MEMBER,[WAN,PRIMARY]),*watchset])
            monitor(m,management,'remove-ax-'+str(i),lambda:drive(name,'apply','both','ru'),[(AX,b.MEMBER,[PRIMARY,WAN]),*watchset])
        drive(name,'apply','ru','both')
        for i in range(3):
            monitor(m,management,'refresh-remove-'+str(i),lambda:drive(name,'apply','both','smallChange'),[(AX,b.MEMBER,[PRIMARY,WAN]),*watchset])
            monitor(m,management,'refresh-add-'+str(i),lambda:drive(name,'apply','smallChange','both'),[(AX,b.MEMBER,[WAN,PRIMARY]),*watchset])
        for before,after,expected in [('both','backup',[PRIMARY,BACKUP]),('backup','both',[BACKUP,PRIMARY])]:
            monitor(m,management,after,lambda:drive(name,'apply',before,after),[(RUSSIA,b.MEMBER,expected),(b.OUTSIDE,b.MEMBER,[WAN]),(RUSSIA,b.NONMEMBER,[WAN])])
        drive(name,'apply','both','block')
        pathcheck(m,RUSSIA,b.MEMBER,None);pathcheck(m,b.OUTSIDE,b.MEMBER,WAN);pathcheck(m,RUSSIA,b.NONMEMBER,WAN)
        drive(name,'apply','block','host');pathcheck(m,RUSSIA,b.MEMBER,WAN)
        drive(name,'apply','host','both')
        drive(name,'loss','both');pathcheck(m,RUSSIA,b.MEMBER,None);pathcheck(m,AX,b.MEMBER,None)
        pathcheck(m,b.OUTSIDE,b.MEMBER,WAN);pathcheck(m,RUSSIA,b.NONMEMBER,WAN)
        drive(name,'restore','both');pathcheck(m,RUSSIA,b.MEMBER,PRIMARY)
        if (D/'unexpected.jsonl').exists(): gate_failures.append('unexpected source at sink')
        transfer = [int(v) for v in b.cmd('awg','show','awgm','transfer',secret=True).split()[1:]]
        assert len(transfer) == 2 and min(transfer) > 0
        print(json.dumps(dict(result='FAIL' if gate_failures else 'PASS',
                              egress=[WAN,PRIMARY,BACKUP], capabilityLoss='blocked',
                              transfer=transfer, failedChecks=gate_failures)),flush=True)
        if gate_failures: raise RuntimeError('traffic gate failed: '+', '.join(gate_failures))

if __name__=='__main__':
    if sys.argv[1]=='sink': sink(sys.argv[2:])
    elif sys.argv[1]=='watch': watch(*sys.argv[2:])
    elif sys.argv[1]=='once': print(json.dumps(observe(*sys.argv[2:],timeout=.6)))
    elif sys.argv[1]=='fixed': print(json.dumps(observe(sys.argv[2],sys.argv[3],timeout=.6,port=int(sys.argv[4]))))
    elif len(sys.argv)>2 and sys.argv[2]=='coordinator': coordinator_traffic(sys.argv[1])
    elif len(sys.argv)>2 and sys.argv[2]=='coordinator-persisted': coordinator_traffic(sys.argv[1],persisted=True)
    elif len(sys.argv)>2 and sys.argv[2]=='coordinator-prepared': coordinator_traffic(sys.argv[1],True)
    elif len(sys.argv)>2 and sys.argv[2]=='mixed': mixed_paths(sys.argv[1])
    elif len(sys.argv)>2 and sys.argv[2]=='reference': benchmark(sys.argv[1],True)
    elif len(sys.argv)>2 and sys.argv[2]=='benchmark': benchmark(sys.argv[1])
    elif len(sys.argv)>2 and sys.argv[2]=='diagnose': diagnose(sys.argv[1])
    else: main(sys.argv[1])
