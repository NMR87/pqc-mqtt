"""Apply a service-specific D03 egress path on one D02 guest, or restore it."""
import argparse
import ctypes
import fcntl
import json
import socket
import struct
import subprocess

IP = {3:'192.0.2.103', 4:'192.0.2.104', 5:'192.0.2.105', 6:'192.0.2.106'}
PEER = {3:6, 4:5, 5:4, 6:3}
SEG, BACK, QUEUE, OUT = ('d03seg','d03back','d03queue','d03out')
TAG = 'D03-20261204-v1'
MARK = '0xd0300001'
PREF = [53001,53002,53003,53004,53005]
ICMP_ID = 53303

def run(*args):
    return subprocess.check_output(list(map(str,args)),text=True).strip()

def listing(*args):
    return json.loads(run('tc','-j',*args) or '[]')

def links():
    return {x['ifname']: x for x in json.loads(run('ip','-j','link'))}

def filters(direction='egress'):
    return listing('filter','show','dev','ens3',direction)

def verify_owned():
    ls=links()
    if any(name in ls and ls[name].get('ifalias')!=TAG for name in (SEG,BACK,QUEUE,OUT)):
        raise RuntimeError('unowned D03 name')
    return ls

def status():
    ls=verify_owned()
    return dict(root=listing('qdisc','show','dev','ens3'),egress=filters(),ingress=filters('ingress'),
                queue=listing('-s','-d','qdisc','show','dev',QUEUE) if QUEUE in ls else [],
                segment=listing('-s','filter','show','dev',BACK,'ingress') if BACK in ls else [])

def offloads(dev):
    # Linux SIOCETHTOOL. Segment at the first private veth before netem draws loss.
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    for setter,getter in [(0x18+1,0x18),(0x1f,0x1e),(0x24,0x23),(0x2c,0x2b)]:
        for cmd in (setter,getter):
            value=ctypes.create_string_buffer(struct.pack('II',cmd,0))
            arg=struct.pack('16sP',dev.encode(),ctypes.addressof(value))
            fcntl.ioctl(s,0x8946,arg)
            if cmd==getter and struct.unpack('II',value.raw[:8])[1]:
                raise RuntimeError('private veth segmentation still active')
    s.close()

def roots():
    return listing('qdisc','show','dev','ens3')

def remove():
    ls=verify_owned()
    if SEG not in ls and QUEUE not in ls:
        if any(q['kind']=='clsact' for q in roots()):
            raise RuntimeError('unowned ens3 clsact')
        return
    # The tag identifies our veth pair. Never remove another user's filters.
    if any(q['kind']=='clsact' for q in roots()):
        fs=filters()
        if any(f['pref'] not in PREF for f in fs) or filters('ingress'):
            raise RuntimeError('changed shared clsact')
        run('tc','qdisc','del','dev','ens3','clsact')
    for dev in (SEG,QUEUE):
        if dev in ls:run('ip','link','del','dev',dev)

def configure(host,profile,delay_us,seed):
    ls=verify_owned()
    if SEG not in ls:
        if any(q['kind']=='clsact' for q in roots()) or any(n in ls for n in (BACK,QUEUE,OUT)):
            raise RuntimeError('shared hook or name already occupied')
        for left,right in [(SEG,BACK),(QUEUE,OUT)]:
            run('ip','link','add',left,'type','veth','peer','name',right)
            for dev in (left,right):
                run('ip','link','set',dev,'alias',TAG)
                run('sysctl','-qw',f'net.ipv6.conf.{dev}.disable_ipv6=1')
                run('ip','link','set',dev,'up')
        for dev in (SEG,BACK,QUEUE,OUT):offloads(dev)
        for dev in (BACK,OUT):run('tc','qdisc','add','dev',dev,'clsact')
        run('tc','filter','add','dev',BACK,'ingress','protocol','ip','flower',
            'action','mirred','egress','redirect','dev',QUEUE)
        run('tc','filter','add','dev',OUT,'ingress','protocol','ip','flower','action','skbedit','mark',MARK,
            'pipe','action','mirred','egress','redirect','dev','ens3')
        run('tc','qdisc','add','dev','ens3','clsact')
        run('tc','filter','add','dev','ens3','egress','protocol','ip','pref',PREF[0],'handle',MARK,'fw',
            'action','skbedit','mark','0','pipe','action','gact','pass')
    elif not all(dev in ls for dev in (BACK,QUEUE,OUT)):
        raise RuntimeError('incomplete D03 devices')
    # No profile switch while test traffic is in flight.
    if any(x.get('backlog',0) or x.get('qlen',0) for x in listing('-s','qdisc','show','dev',QUEUE)):
        raise RuntimeError('D03 queue has outstanding packets')
    existing=filters()
    for pref in PREF[1:]:
        if any(f['pref']==pref for f in existing):
            run('tc','filter','del','dev','ens3','egress','pref',pref)
    old=listing('qdisc','show','dev',QUEUE)
    if any(x['handle']=='d03:' for x in old):run('tc','qdisc','del','dev',QUEUE,'root','handle','d03:')
    if profile=='LAN':return
    rate='10mbit' if profile=='R10' else '1mbit'
    netem=['tc','qdisc','replace','dev',QUEUE,'root','handle','d03:','netem','limit','4096',
           'delay',f'{delay_us}us','rate',rate]
    if profile=='LOSS':netem+=['loss','random','1%','seed',seed]
    run(*netem)
    peer=IP[PEER[host]]
    rule=['tc','filter','add','dev','ens3','egress','protocol','ip','pref']
    redirect=['action','mirred','egress','redirect','dev',SEG]
    for i,port in enumerate(([18883,28883] if host in (3,6) else [28883]),1):
        run(*rule,PREF[i],'flower','src_ip',IP[host],'dst_ip',peer,'ip_proto','tcp',
            'dst_port' if host in (3,4) else 'src_port',port,*redirect)
    run(*rule,PREF[3],'u32','match','ip','src',IP[host],'match','ip','dst',peer,
        'match','ip','protocol','1','0xff','match','u16',hex(ICMP_ID),'0xffff','at','24',*redirect)

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('host',type=int,choices=IP)
    p.add_argument('action',choices=['show','remove','LAN','R10','R1','LOSS'])
    p.add_argument('delay',type=int,nargs='?',default=49500)
    p.add_argument('seed',type=int,nargs='?',default=1)
    a=p.parse_args()
    if socket.gethostname().split('.')[0]!=f'vm-00{a.host}':raise RuntimeError('wrong host')
    if a.action=='remove':remove()
    elif a.action!='show':configure(a.host,a.action,a.delay,a.seed)
    print(json.dumps(status()))
