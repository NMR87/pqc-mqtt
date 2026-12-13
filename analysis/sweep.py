"""Pointwise block-paired estimates, including Fieller confidence sets, using the Python standard library."""
import csv
import itertools
import math
import statistics as st
from collections import Counter, defaultdict

T = {3:3.182446305284263,4:2.776445105197799,7:2.364624251592785,8:2.306004135204166,9:2.2621571628540993}
PAIRS=[('S4','S2'),('S5','S2'),('S6','S1'),('S3','S2'),('S2','S1'),('S5','S4')]
METRICS=['wall_ms','cpu_ms','client_bytes','client_packets','payload_Bps','transit_bytes','transit_packets','broker_bytes','broker_packets']


def estimates(x,y):
    n=len(x);a=st.mean(x);b=st.mean(y);d=[u-v for u,v in zip(x,y,strict=True)]
    t2=T[n-1]**2/n; h=math.sqrt(t2*st.variance(d));diff=st.mean(d)
    A=b*b-t2*st.variance(y);B=-2*(a*b-t2*st.covariance(x,y));C=a*a-t2*st.variance(x)
    disc=B*B-4*A*C
    lo=hi=''; state='bounded'
    if A==0:
        if B:
            point=100*(-C/B-1)
            if B>0:lo,hi='-inf',point
            else:lo,hi=point,'inf'
            state='half-line'
        else:state='all' if C<=0 else 'empty'
    elif disc>=0:
        roots=sorted([100*((-B+sign*math.sqrt(disc))/(2*A)-1) for sign in (-1,1)])
        lo,hi=roots
        if A<0:state='outside'
    else:state='all' if A<0 else 'empty'
    return dict(n_pairs=n,path_mean=a,ref_mean=b,delta=diff,delta_low=diff-h,delta_high=diff+h,
                percent=100*(a/b-1) if b else '',percent_low=lo,percent_high=hi,fieller_set=state)


def quantile(values,p):
    r=(len(values)-1)*p; i=math.floor(r);return values[i]+(r-i)*(values[min(i+1,len(values)-1)]-values[i])


def write(dest,name,rows):
    with (dest/name).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0].keys(),lineterminator='\n');w.writeheader();w.writerows(rows)


def load(src):
    with (src/'calls.csv').open() as f: observations=list(csv.DictReader(f))
    groups=defaultdict(list)
    for r in observations:
        if r['phase']=='warmup':continue
        r['wall_ms']=int(r['real_ns'])/1e6;r['cpu_ms']=(float(r['user_s'])+float(r['sys_s']))*1000
        r['payload_Bps']=int(r['size'])*1000/r['wall_ms']
        for m in METRICS:
            if m not in ('wall_ms','cpu_ms','payload_Bps'):r[m]=int(r[m]) if r[m] else None
        groups[int(r['qos']),int(r['size']),r['path']].append(r)
    assert len(groups)==414 and all(len(v)==100 for v in groups.values())
    return groups


def analyse(src,dest):
    groups=load(src); cell=[];blocks=[];values={}; order={}
    for (q,size,path),rows in sorted(groups.items()):
        for b,entries in itertools.groupby(sorted(rows,key=lambda r:r['block']),key=lambda r:r['block']):
            subset=list(entries); assert len(subset)==10
            order[q,size,path,b]=(int(subset[0]['position']),subset[0]['epoch'])
            record=dict(qos=q,size=size,path=path,block=b,window=subset[0]['window'],position=subset[0]['position'],epoch=subset[0]['epoch'])
            for m in METRICS:
                record[m]=st.mean(r[m] for r in subset) if subset[0][m] is not None else ''
                values[q,size,path,b,m]=record[m]
            blocks.append(record)
        for m in METRICS:
            if rows[0][m] is None:continue
            v=sorted(r[m] for r in rows)
            cell.append(dict(qos=q,size=size,path=path,metric=m,n=100,mean=st.mean(v),sd=st.stdev(v),q1=quantile(v,.25),median=quantile(v,.5),q3=quantile(v,.75),p95=quantile(v,.95)))
    write(dest,'block_means.csv',blocks);write(dest,'cell_statistics.csv',cell)
    con=[];sensitivity=[];timelines=[];core=[]
    for q,size in sorted({(q,s) for q,s,_ in groups}):
        for p,r in PAIRS+[('S6','S4'),('S6','S5')]:
            for m in METRICS:
                if (p,r) not in PAIRS and not m.startswith('transit'):continue
                bs=[f'B{i:02d}' for i in range(1,11)]
                x=[values[q,size,p,b,m] for b in bs];y=[values[q,size,r,b,m] for b in bs]
                if '' in x or '' in y:continue
                keys=dict(qos=q,size=size,path=p,ref=r,metric=m)
                base={**keys,**estimates(x,y)};con.append(base)
                if q==1 and size==1:core.append(base)
                if (p,r) not in PAIRS[:3] or m!='wall_ms':continue
                for i,b in enumerate(bs):
                    timelines.append(dict(**keys,block=b,window=f'W{i//2+1:02d}',epoch=order[q,size,p,b][1],
                                          path_position=order[q,size,p,b][0],ref_position=order[q,size,r,b][0],
                                          path_mean=x[i],ref_mean=y[i],delta=x[i]-y[i]))
                w_x=[st.mean(x[i:i+2]) for i in range(0,10,2)];w_y=[st.mean(y[i:i+2]) for i in range(0,10,2)]
                sensitivity.append(dict(**keys,analysis='five_windows',subset='all',**estimates(w_x,w_y)))
                for i,b in enumerate(bs):
                    sensitivity.append(dict(**keys,analysis='omit_block',subset=b,**estimates(x[:i]+x[i+1:],y[:i]+y[i+1:])))
                for j in range(5):
                    sensitivity.append(dict(**keys,analysis='omit_window',subset=f'W{j+1:02d}',
                        **estimates(w_x[:j]+w_x[j+1:],w_y[:j]+w_y[j+1:])))
                for first in (True,False):
                    ids=[i for i,b in enumerate(bs) if (order[q,size,p,b][0]<order[q,size,r,b][0])==first]
                    assert len(ids)==5
                    sensitivity.append(dict(**keys,analysis='order',subset='path_first' if first else 'ref_first',
                                            **estimates([x[i] for i in ids],[y[i] for i in ids])))
    write(dest,'path_contrasts.csv',con);write(dest,'core_contrasts.csv',core)
    write(dest,'sensitivity.csv',sensitivity);write(dest,'paired_block_values.csv',timelines)
    write(dest,'core_path_statistics.csv',[v for v in cell if v['qos']==1 and v['size']==1])
    lookup={(v['qos'],v['size'],v['path'],v['metric']):v['mean'] for v in cell}
    steps=[];summary=[]
    for q,size,path in sorted(groups):
        for m in METRICS:
            if (q,size,path,m) not in lookup:continue
            v=lookup[q,size,path,m]
            if q<2:steps.append(dict(size=size,path=path,metric=m,qos_from=q,qos_to=q+1,delta=lookup[q+1,size,path,m]-v))
        if q==1 and size in (1,max(s for _,s,_ in groups)):
            summary.append(dict(path=path,size=size,wall_ms=lookup[q,size,path,'wall_ms'],time_factor=lookup[q,size,path,'wall_ms']/lookup[q,size,'S1','wall_ms'],
                     client_bytes=lookup[q,size,path,'client_bytes'],byte_factor=lookup[q,size,path,'client_bytes']/lookup[q,size,'S1','client_bytes']))
    relatives=[]
    for (q,size,path,m),mean in sorted(lookup.items()):
        if (q,size,'S1',m) in lookup:
            baseline=lookup[q,size,'S1',m]
            relatives.append(dict(qos=q,size=size,path=path,reference='S1',metric=m,
                                  path_mean=mean,reference_mean=baseline,ratio=mean/baseline))
    write(dest,'aggregated_rel_S1-S6.csv',relatives)
    write(dest,'qos_steps.csv',steps);write(dest,'table3_d04.csv',summary)
    with (src/'tls_links.csv').open() as f:
        modes=Counter((r['path'],r['leg'],r['phase'],r['qos'],r['size'],r['mode']) for r in csv.DictReader(f))
    tls=[]
    for p,l,ph,q,s in sorted({k[:5] for k in modes}):
        full=modes[p,l,ph,q,s,'full'];resume=modes[p,l,ph,q,s,'resumed']
        tls.append(dict(path=p,leg=l,phase=ph,qos=q,size=s,full=full,resumed=resume,classified=full+resume,unknown=0,
                        resumed_fraction=resume/(full+resume)))
    write(dest,'tls_modes.csv',tls)
