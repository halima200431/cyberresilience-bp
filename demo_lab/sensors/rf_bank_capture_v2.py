"""Bounded passive IPv4/TCP metadata experiment for the local bank frontend.
Runs only in the dedicated lab-side container. No packet content is exported.
The feature definitions below are candidates, NOT a CICFlowMeter E0 replica.
Revision 04C.2: identifiable oversized segments invalidate their entire tuple
for the capture session. No packet splitting or inferred segment statistics.
"""
from collections import Counter
from dataclasses import dataclass
import ipaddress
import json
import math
import re
import socket
import statistics
import struct
import subprocess
import sys
import time

PORT = 8080
MAX_FRAMES = 50000
MAX_FLOWS = 1000
MAX_ROWS = 500
MAX_FLOW_US = 120_000_000
FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = (1,2,4,8,16,32,64,128)

@dataclass(frozen=True)
class Packet:
    ts: int  # kernel wall-clock microseconds
    client: tuple  # only in memory; not exported
    forward: bool
    payload: int
    header: int
    flags: int
    window: int
    seq: int
    ack: int


class OversizeTarget(ValueError):
    """Recoverable only when the bank TCP tuple and headers were parsed safely."""
    def __init__(self, client, ts):
        super().__init__('possible_offload_or_oversize')
        self.client = client
        self.ts = ts


def decode(frame, wire_len, bank, mtu, ts):
    """Return bank HTTP TCP header metadata; reject questionable target frames."""
    if len(frame) < 14 or frame[12:14] != b'\x08\x00': return None
    if len(frame) < 34: raise ValueError('short_ipv4_header')
    ip = frame[14:]
    src, dst = ip[12:16], ip[16:20]
    if bank not in (src, dst) or ip[9] != 6: return None
    ihl = (ip[0] & 15) * 4
    total, frag = struct.unpack_from('!H',ip,2)[0], struct.unpack_from('!H',ip,6)[0]
    if ip[0] >> 4 != 4 or not 20 <= ihl <= 60 or len(ip) < ihl + 20:
        raise ValueError('invalid_ip_header')
    if frag & 0x3fff: raise ValueError('fragmented_bank_tcp')
    tcp = ip[ihl:]
    sport, dport, seq, ack = struct.unpack_from('!HHII',tcp)
    fwd = dst == bank and dport == PORT and src != bank
    bwd = src == bank and sport == PORT and dst != bank
    if not (fwd or bwd): return None
    thl = (tcp[12] >> 4) * 4
    if not 20 <= thl <= 60 or len(tcp) < thl or total < ihl+thl or total+14 > wire_len:
        raise ValueError('invalid_tcp_length')
    if total > mtu: raise OversizeTarget((src,sport) if fwd else (dst,dport),ts)
    return Packet(ts,(src,sport) if fwd else (dst,dport),fwd,total-ihl-thl,thl,tcp[13],struct.unpack_from('!H',tcp,14)[0],seq,ack)


def desc(values):
    if not values: return (0,0,0,0)
    return max(values), min(values), statistics.mean(values), statistics.stdev(values) if len(values)>1 else 0


def gaps(packets): return [b.ts-a.ts for a,b in zip(packets,packets[1:])]


def acknowledge(actual, expected): return (actual-expected) % (1<<32) < (1<<31)


def bulk(packets, forward):
    # Candidate convention: >=4 data packets in one direction, <=1 s gap;
    # opposite direction data terminates a run; pure ACKs do not.
    runs=[]; run=[]
    for p in packets:
        if not p.payload: continue
        if p.forward != forward or (run and p.ts-run[-1].ts>1_000_000):
            if len(run)>=4: runs.append(run)
            run=[]
        if p.forward == forward: run.append(p)
    if len(run)>=4: runs.append(run)
    if not runs: return 0,0,0
    size=sum(p.payload for r in runs for p in r); count=sum(map(len,runs))
    duration=sum(r[-1].ts-r[0].ts for r in runs)
    if duration<=0: raise ValueError('zero_bulk_duration')
    return size/len(runs),count/len(runs),size*1_000_000/duration


def candidate_features(packets):
    """Return E0-ordered numerical candidates under explicitly local definitions."""
    f=[p for p in packets if p.forward]; b=[p for p in packets if not p.forward]
    if not f or not b: raise ValueError('unidirectional')
    dur=packets[-1].ts-packets[0].ts
    if not 0<dur<=MAX_FLOW_US: raise ValueError('unsupported_duration')
    gi=gaps(packets)
    if min(gi)<0: raise ValueError('timestamp_regression')
    fl=[p.payload for p in f]; bl=[p.payload for p in b]; lengths=fl+bl
    fb,bb=sum(fl),sum(bl); nf,nb=len(f),len(b); sec=dur/1_000_000
    def temporal(values, total=False):
        mx,mn,avg,std=desc(values)
        return ([sum(values)] if total else [])+[avg,std,mx,mn]
    def flags(ps,flag): return sum(bool(p.flags & flag) for p in ps)
    fheader=sum(p.header for p in f); bheader=sum(p.header for p in b)
    mx,mn,avg,std=desc(lengths)
    subflows=1+sum(g>1_000_000 for g in gi)
    active=[]; idle=[]; start=packets[0].ts
    for a,z in zip(packets,packets[1:]):
        if z.ts-a.ts>5_000_000:
            active.append(a.ts-start); idle.append(z.ts-a.ts); start=z.ts
    active.append(packets[-1].ts-start)
    row=[PORT,dur,nf,nb,fb,bb,*desc(fl),*desc(bl),(fb+bb)/sec,(nf+nb)/sec,
         *temporal(gi),*temporal(gaps(f),True),*temporal(gaps(b),True),
         flags(f,PSH),flags(b,PSH),flags(f,URG),flags(b,URG),fheader,bheader,nf/sec,nb/sec,
         mn,mx,avg,std,std**2,*[flags(packets,z) for z in (FIN,SYN,RST,PSH,ACK,URG,CWR,ECE)],
         nb/nf,(fb+bb)/(nf+nb),fb/nf,bb/nb,fheader,*bulk(packets,True),*bulk(packets,False),
         nf/subflows,fb/subflows,nb/subflows,bb/subflows,f[0].window,b[0].window,
         sum(p.payload>0 for p in f),min(p.header for p in f),*temporal(active),*temporal(idle)]
    if len(row)!=78 or not all(math.isfinite(x) and 0<=x<=3.4028234663852886e38 for x in row):
        raise ValueError('invalid_feature_vector')
    return row


class Flow:
    def __init__(self,p):
        self.packets=[]; self.syn=p.seq; self.server_syn=None; self.established=False
        self.fin={}; self.acked=set()
    def add(self,p):
        self.packets.append(p)
        if not p.forward and p.flags & (SYN|ACK)==(SYN|ACK) and p.ack==(self.syn+1)%(1<<32):
            self.server_syn=p.seq
        if p.forward and self.server_syn is not None and p.flags & ACK and not p.flags & SYN and acknowledge(p.ack,(self.server_syn+1)%(1<<32)):
            self.established=True
        if p.flags & ACK and (not p.forward) in self.fin and acknowledge(p.ack,self.fin[not p.forward]):
            self.acked.add(not p.forward)
        if p.flags & FIN:
            self.fin[p.forward]=(p.seq+p.payload+1)%(1<<32)
        if p.flags & RST: return 'RST' if self.established else 'incomplete_handshake'
        if len(self.fin)==2 and len(self.acked)==2: return 'FIN' if self.established else 'incomplete_handshake'
        return None


class Meter:
    def __init__(self):
        self.flows={}; self.rows=[]; self.counts=Counter(); self.issues=Counter(); self.last=None
        self.completed=[]  # local tuple, closure reason, feature row; never exported
        self.quarantined=set()
    def quarantine(self, event):
        self.counts['target_packets']+=1
        self.counts['possible_offload_or_oversize']+=1
        if self.last is not None and event.ts<self.last:
            self.issues['timestamp_regression']+=1; return
        self.last=event.ts
        if event.client in self.quarantined: return
        self.quarantined.add(event.client)
        if self.flows.pop(event.client,None) is not None:
            self.counts['quarantined_open_connections']+=1
        # A late oversized segment or reuse of the same tuple invalidates even
        # a previously completed row in this session. Never guess segmentation.
        kept=[]
        for client,end,row in self.completed:
            if client==event.client:
                self.counts['completed_'+end]-=1
                self.counts['quarantined_completed_rows']+=1
            else: kept.append((client,end,row))
        self.completed=kept
        self.rows=[row for _,_,row in kept]
    def add(self,p):
        self.counts['target_packets']+=1
        if self.last is not None and p.ts<self.last:
            self.issues['timestamp_regression']+=1; return
        self.last=p.ts
        if p.client in self.quarantined:
            self.counts['quarantined_target_packets']+=1; return
        flow=self.flows.get(p.client)
        if flow and p.ts-flow.packets[0].ts>MAX_FLOW_US:
            self.counts['timeout_rejected']+=1; self.flows.pop(p.client); flow=None
        if p.forward and p.flags & SYN and not p.flags & (ACK|RST|FIN):
            if flow and (flow.established or flow.syn!=p.seq):
                self.counts['reused_tuple_rejected']+=1; self.flows.pop(p.client); flow=None
            if flow is None:
                if len(self.flows)>=MAX_FLOWS:
                    self.issues['active_flow_limit']+=1; return
                flow=Flow(p); self.flows[p.client]=flow
        if flow is None:
            self.counts['outside_observed_connection']+=1; return
        end=flow.add(p)
        if end:
            self.flows.pop(p.client)
            if end=='incomplete_handshake': self.counts[end]+=1; return
            if len(self.rows)>=MAX_ROWS:
                self.issues['closed_flow_limit']+=1; return
            try: row=candidate_features(flow.packets)
            except ValueError as e: self.counts[str(e)]+=1; return
            self.rows.append(row); self.completed.append((p.client,end,row)); self.counts['completed_'+end]+=1
    def finish(self):
        self.counts['unfinished_connections']=len(self.flows)
        self.counts['quarantined_tuples']=len(self.quarantined)
        return {'counts':dict(self.counts),'issues':dict(self.issues),'rows':[] if self.issues else self.rows}


def capture(bank_ip, duration):
    # Only a private IPv4 address passed by the verified host-side lab binding.
    addr=ipaddress.IPv4Address(bank_ip)
    if not addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_unspecified: raise ValueError('not a private bank IPv4')
    if duration not in (60,120): raise ValueError('unsupported capture duration')
    interfaces=json.loads(subprocess.check_output(['ip','-j','-4','addr','show'],timeout=5))
    matches=[i for i in interfaces if re.fullmatch(r'eth[0-9]+',i['ifname']) and any(a.get('local')==bank_ip for a in i.get('addr_info',[]))]
    if len(matches)!=1: raise ValueError('bank frontend interface not uniquely found')
    iface=matches[0]; mtu=int(iface['mtu']); meter=Meter(); frames=0; stats=None
    # No promiscuous mode, no payload output or packet files, no transmission.
    stamp_opt=getattr(socket,'SO_TIMESTAMPNS',35)
    buf=bytearray(160)
    started=time.time()
    with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)) as s:
        s.bind((iface['ifname'],3)); s.setsockopt(socket.SOL_SOCKET,stamp_opt,1)
        s.settimeout(0.5)
        deadline=time.monotonic()+duration
        while time.monotonic()<deadline:
            if frames>=MAX_FRAMES:
                meter.issues['frame_limit']+=1; break
            try: n,anc,flags,_=s.recvmsg_into([buf],128,socket.MSG_TRUNC)
            except socket.timeout: continue
            frames+=1
            stamp=[data for level,typ,data in anc if level==socket.SOL_SOCKET and typ==stamp_opt]
            if len(stamp)!=1 or len(stamp[0])!=struct.calcsize('@ll') or flags & socket.MSG_CTRUNC:
                meter.issues['kernel_timestamp_missing']+=1; break
            sec,nsec=struct.unpack('@ll',stamp[0]); ts=sec*1_000_000+nsec//1000
            try: p=decode(memoryview(buf)[:min(n,len(buf))].tobytes(),n,addr.packed,mtu,ts)
            except OversizeTarget as e:
                meter.quarantine(e)
                if meter.issues: break
                continue
            except ValueError as e:
                meter.issues[str(e)]+=1; break
            if p is not None: meter.add(p)
            if meter.issues: break
        # Linux PACKET_STATISTICS (local socket only; not an end-to-end loss proof).
        try: stats=struct.unpack('=II',s.getsockopt(263,6,8))
        except (OSError,struct.error): meter.issues['packet_statistics_unavailable']+=1
        if stats and stats[1]: meter.issues['kernel_socket_drops']+=stats[1]
    out=meter.finish()
    out.update(schema_version=1,capture_revision='04C.2',started_epoch=started,ended_epoch=time.time(),frames_read=frames,
               socket_packets=stats[0] if stats else None,socket_drops=stats[1] if stats else None)
    return out


if __name__=='__main__':
    try:
        if len(sys.argv)!=3: raise ValueError('bank binding required')
        print(json.dumps(capture(sys.argv[1],int(sys.argv[2])),allow_nan=False),flush=True)
    except (ValueError,OSError,KeyError,subprocess.SubprocessError) as e:
        print(json.dumps({'error':type(e).__name__}),flush=True); sys.exit(2)
