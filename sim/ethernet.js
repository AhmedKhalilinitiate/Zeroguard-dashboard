/* Synthetic Ethernet and ARP for Ethernet and resilience projects. No sockets, clocks or device APIs. */
(function (root) {
"use strict";
const MAC_AGE = 300, ARP_AGE = 600, BROADCAST = "ff:ff:ff:ff:ff:ff";
const eventLimit = 1600;
const fail = message => { throw new Error(message); };
const order = (a,b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
const vlanId = n => {
  if (!Number.isInteger(n) || n < 1 || n > 4094) fail("Use a VLAN number from 1 to 4094.");
  return n;
};
function mac(device, link) {
  // Stable, locally administered unicast addresses from fictional interface IDs.
  // Keep arithmetic below Number.MAX_SAFE_INTEGER. Ambiguities fail at validation.
  let n = 17;
  for (const ch of device + "/" + link) n = (n * 257 + ch.charCodeAt(0)) % 2**40;
  return "02:" + n.toString(16).padStart(10,"0").match(/../g).join(":");
}
function portConfig(d, peer, p, addressable) {
  if (!p || typeof p !== "object" || Array.isArray(p)) fail("Both cable ends require a port configuration.");
  const fields = allowed => {
    if (Object.keys(p).some(k => !allowed.includes(k))) fail("Unexpected field for " + p.mode + " port.");
  };
  if (addressable(d)) {
    fields(["mode"]);
    if (p.mode !== "untagged") fail("IP interfaces use untagged Ethernet in this model.");
    return {mode:"untagged"};
  }
  if (p.mode === "access") {
    fields(["mode","vlan","secureMac"]);
    const result = {mode:"access", vlan:vlanId(p.vlan)};
    if (p.secureMac !== undefined) {
      if (d.role !== "switch" || typeof p.secureMac !== "string" ||
          !/^[0-9a-f][02468ace](:[0-9a-f]{2}){5}$/i.test(p.secureMac) ||
          p.secureMac === "00:00:00:00:00:00") fail("Use one unicast source MAC on a switch access port.");
      result.secureMac = p.secureMac.toLowerCase();
    }
    return result;
  }
  if (p.mode !== "trunk" || d.role !== "switch" || peer.role !== "switch")
    fail("Trunks require two switches. Use access mode for other bridge ports.");
  fields(["mode","allowed","native"]);
  if (!Array.isArray(p.allowed) || !p.allowed.length || p.allowed.length > 4094 ||
      new Set(p.allowed).size !== p.allowed.length) fail("Provide distinct allowed VLANs.");
  const allowed = p.allowed.map(vlanId).sort((a,b) => a-b);
  const native = p.native === null ? null : vlanId(p.native);
  if (native !== null && !allowed.includes(native)) fail("Include the native VLAN in the allowed list.");
  return {mode:"trunk", allowed, native};
}
function configure(t, cable, input, addressable, vlan) {
  if (input !== undefined && (!input || !Object.hasOwn(input,"a") || !Object.hasOwn(input,"b") ||
      Object.keys(input).length !== 2)) fail("Configure exactly two cable ends.");
  const find = side => t.devices.find(d => d.id === cable[side]);
  const ports = {};
  for (const side of ["a","b"]) {
    const d = find(side), peer = find(side === "a" ? "b" : "a");
    const value = input === undefined ? (addressable(d) ? {mode:"untagged"} : {mode:"access",vlan}) : input[side];
    ports[side] = portConfig(d,peer,value,addressable);
    if (addressable(d) && t.links.some(l => l.kind === "data" && l !== cable &&
        ["a","b"].some(k => l.ports[k].mode === "untagged" && mac(l[k],l.id) === mac(d.id,cable.id))))
      fail("Interface MAC collision. Rename the cable.");
  }
  if (mac(cable.a,cable.id) === mac(cable.b,cable.id)) fail("MAC collision. Rename a device.");
  cable.ports = ports;
}
const end = (l,id) => l.ports[l.a === id ? "a" : "b"];
const other = (l,id) => l.a === id ? l.b : l.a;
const member = (p,vlan) => p.mode === "access" ? p.vlan === vlan : p.allowed.includes(vlan);
function describe(p) {
  if (p.mode === "untagged") return "untagged";
  if (p.mode === "access") return "access " + p.vlan + (p.secureMac ? " · locked" : "");
  return "trunk " + p.allowed.join(", ") + (p.native === null ? " · tagged" : " · native " + p.native);
}
// This explicit training guard prevents silent VLAN translation. Real switches
// can leak untagged traffic instead. It is not a claim of automatic protection.
function mismatch(l) {
  const {a,b} = l.ports;
  if ([a.mode,b.mode].includes("untagged")) return "";
  if (a.mode !== b.mode) return "access/trunk mismatch";
  if (a.mode === "access" && a.vlan !== b.vlan) return "access VLAN mismatch";
  if (a.mode === "trunk" && a.native !== b.native) return "native VLAN mismatch";
  return "";
}
const sessions = new WeakMap();
function session() {
  const key = {}, state = {time:0, sequence:0, mac:new Map(), arp:new Map(), signature:null};
  sessions.set(key,state);
  return key;
}
function stateOf(key) {
  const s = sessions.get(key);
  if (!s) fail("Start a local Ethernet session.");
  return s;
}
function tables(key) {
  const s = stateOf(key);
  const rows = map => Array.from(map.values(), row => ({...row, remaining:row.expires-s.time}));
  return {time:s.time, mac:rows(s.mac), arp:rows(s.arp)};
}
function advance(key, seconds) {
  if (!Number.isSafeInteger(seconds) || seconds < 0 || seconds > 86400) fail("Advance 0–86400 simulated seconds.");
  const s = stateOf(key);
  s.time += seconds;
  const expired = [];
  for (const kind of ["mac","arp"]) {
    for (const [id,row] of s[kind]) if (row.expires <= s.time) {
      expired.push({kind,...row});
      s[kind].delete(id);
    }
  }
  return expired;
}
function flush(key,kind) {
  if (!["mac","arp","both"].includes(kind)) fail("Select MAC, ARP or both tables.");
  const s = stateOf(key);
  if (kind !== "arp") s.mac.clear();
  if (kind !== "mac") s.arp.clear();
}
function simulation(t, by, key = session(), control = null) {
  const s = stateOf(key);
  const signature = JSON.stringify([t.devices.map(({x,y,label,...d}) => d), t.links]);
  if (s.signature !== signature) {
    flush(key,"both");
    s.signature = signature;
  }
  const sequence = ++s.sequence % 65536, packets = [];
  let omitted = 0, onFrame = null, beforeFrame = null;
  function log(action,device,detail,attrs = {}) {
    if (packets.length >= eventLimit) { omitted++; return; }
    const entry={n:packets.length+1,time:s.time,action,device,detail,...attrs};
    packets.push(entry);
    if(action==="frame"&&attrs.protocol==="IPv4")onFrame?.(entry);
  }
  for (const e of advance(key,1)) log("expire",e.device,e.kind.toUpperCase()+" · "+(e.ip || e.mac),{link:e.link});
  const cables = t.links.filter(l => l.kind === "data").sort(order);
  const adj = new Map(t.devices.map(d => [d.id,[]]));
  for (const l of cables) {
    adj.get(l.a).push(l);
    adj.get(l.b).push(l);
  }
  const arpKey = (id,link,ip) => [id,link,ip].join("/");
  const macKey = (id,vlan,addr) => [id,vlan,addr].join("/");
  function remember(device,link,ip,address,direction) {
    s.arp.set(arpKey(device,link,ip), {device,link,ip,mac:address,expires:s.time+ARP_AGE});
    log("arp-learn",device,ip+" → "+address,{direction,link});
  }
  function result() {
    return {packets,omitted,clock:s.time};
  }
  // One breadth-first traversal per frame. Never search for an alternate
  // route around a denied port. Check all flood recipients for duplicate IPs.
  function send(origin, iface, dst, protocol, target, direction, packet, inspect) {
    const src = mac(origin.id,iface.link), broadcast = dst === BROADCAST;
    const attrs = {direction,protocol,src,dst,...packet};
    const seen = new Set(), matches = [], queue = [];
    let failure = null, conflict = false, branched = false;
    function drop(reason,device,link,detail,vlan) {
      log("drop",device,detail,{...attrs,link,vlan});
      // After replication a dropped copy is evidence about that branch
      // only. It cannot establish why the intended neighbor did not reply.
      if (branched) {
        if (!failure) failure = {reason:"neighbor",why:origin.id+": no response from "+target+
          ". A flooded copy stopped at "+device+" / "+link+" · "+detail+". Inspect all branches."};
      } else if (!failure || reason === "control") {
        failure = {reason,why:device+" / "+link+" · "+detail};
      }
    }
    function transmit(device,link,vlan,path) {
      const id = other(link,device), peer = by.get(id);
      if(beforeFrame&&protocol==="IPv4"){
        const denied=beforeFrame(device,link,packet,direction);
        if(denied){drop(denied.reason,device,link.id,denied.why,vlan);return;}
      }
      const tx = end(link,device), rx = end(link,id);
      const tag = tx.mode === "trunk" && tx.native !== vlan ? vlan : null;
      if (!link.up || !peer.online) {
        drop("neighbor",device,link.id,!link.up ? "Cable down" : id+" offline",vlan);
        return;
      }
      const guard = mismatch(link);
      if (guard) {
        drop("neighbor",device,link.id,"Lab guard · "+guard,vlan);
        return;
      }
      const local = rx.mode === "trunk" ? (tag ?? rx.native) : rx.mode === "access" ? rx.vlan : vlan;
      log("frame",device,device+" → "+id+" · "+(tag === null ? "untagged" : "802.1Q "+tag),
          {...attrs,link:link.id,peer:id,tag,vlan:local});
      if (rx.mode === "trunk" && !rx.allowed.includes(local)) {
        drop("neighbor",id,link.id,"Ingress excludes VLAN "+local,local);
        return;
      }
      if (rx.secureMac && rx.secureMac !== src) {
        drop("control",id,link.id,"Port security rejected source "+src,local);
        return;
      }
      const port=control?.port(id,link.id,local);
      if (port && port.state !== "forwarding") {
        const fields={...attrs,link:link.id,vlan:local};
        if(port.state==="learning"){
          s.mac.set(macKey(id,local,src),{device:id,link:link.id,vlan:local,mac:src,expires:s.time+MAC_AGE});
          log("mac-learn",id,src+" on learning port "+link.id,fields);
        }
        log("stp-block",id,port.role+" · "+port.state+" ingress",fields);
        return;
      }
      queue.push({d:peer,ingress:link,vlan:local,nodes:[...path.nodes,id],
                  links:[...path.links,link.id],vlans:[...path.vlans,local]});
    }
    const start = adj.get(origin.id).find(l => l.id === iface.link);
    transmit(origin.id,start,null,{nodes:[],links:[],vlans:[]});
    for (let index = 0; index < queue.length; index++) {
      const q = queue[index], {d,ingress,vlan} = q;
      const id = d.id, incoming = end(ingress,id);
      if (incoming.mode === "untagged") {
        const inbound = d.interfaces.find(i => i.link === ingress.id);
        if (protocol==="DHCP") {
          if (id===target && ingress.id===packet.receiverLink) matches.push({...q,iface:inbound});
          continue;
        }
        if (!inbound) continue;
        if (broadcast && inbound.ip === iface.ip) conflict = true;
        if (protocol==="ARP request" && s.arp.has(arpKey(id,ingress.id,iface.ip)))
          remember(id,ingress.id,iface.ip,src,direction);
        if (inbound.ip === target && (broadcast || mac(id,ingress.id) === dst)) {
          matches.push({...q,iface:inbound});
        }
        continue; // IP interfaces never bridge or answer on another port.
      }
      const visit = id+"/"+vlan;
      if (seen.has(visit)) {
        flush(key,"both");
        log("drop",id,"L2 cycle on VLAN "+vlan,{...attrs,link:ingress.id,vlan});
        return {reason:"loop", why:id+": active Ethernet loop on VLAN "+vlan+(control?". Loop outside the modeled switch tree.":". Open one link. STP is not modeled.")};
      }
      seen.add(visit);
      const bridge = d.role === "switch" || d.role === "wireless";
      const fields = {...attrs,link:ingress.id,vlan};
      if (bridge) {
        const sourceKey = macKey(id,vlan,src);
        const entry = s.mac.get(sourceKey);
        s.mac.set(sourceKey,{device:id,link:ingress.id,vlan,mac:src,expires:s.time+MAC_AGE});
        if (!entry || entry.link !== ingress.id) log("mac-learn",id,src+" on "+ingress.id,fields);
      }
      const known = bridge && !broadcast && s.mac.get(macKey(id,vlan,dst));
      if (known && known.link === ingress.id) {
        log("filter",id,"Destination on ingress port",fields);
        continue;
      }
      if (bridge) log(known ? "unicast" : "flood",id,known ? "Known MAC → "+known.link :
                      (broadcast ? "Broadcast" : "Unknown unicast")+" · VLAN "+vlan,fields);
      if (!known && !branched)
        branched = adj.get(id).filter(l => l !== ingress && member(end(l,id),vlan)).length > 1;
      for (const outgoing of adj.get(id)) {
        if (outgoing === ingress || (known && known.link !== outgoing.id)) continue;
        const out = end(outgoing,id);
        if (!member(out,vlan)) {
          log("prune",id,"Egress excludes VLAN "+vlan,{...fields,link:outgoing.id});
          continue;
        }
        const port=control?.port(id,outgoing.id,vlan);
        if(port && port.state!=="forwarding"){
          log("stp-block",id,port.role+" · "+port.state+" egress",{...fields,link:outgoing.id});
          continue;
        }
        if (d.role === "diode" && (ingress.b !== id || outgoing.a !== id)) {
          drop("control",id,outgoing.id,"One-way device blocked "+protocol,vlan);
          continue;
        }
        if (inspect && !bridge) {
          const denied = inspect(d,ingress,outgoing);
          if (denied) {
            drop(denied.reason,id,outgoing.id,denied.why,vlan);
            continue;
          }
        }
        transmit(id,outgoing,vlan,q);
      }
    }
    if (conflict || matches.length > 1) {
      flush(key,"both");
      const why = origin.id+": duplicate IP "+(conflict ? iface.ip : target)+" in the broadcast domain.";
      log("conflict",origin.id,why,attrs);
      return {reason:"neighbor",why,conflict:true};
    }
    if (!matches.length) return failure || {reason:"neighbor",why:origin.id+": no reachable "+target+" on "+iface.link+". Inspect access membership, allowed VLANs and power."};
    return {match:matches[0]};
  }
  function resolve(node,iface,target,direction,packet,inspect) {
    const id = node.id, link = iface.link, src = mac(id,link);
    const key = arpKey(id,link,target);
    let dst = s.arp.get(key)?.mac;
    if (dst) {
      log("arp-hit",id,target+" → "+dst,{direction,link});
    } else {
      log("arp-request",id,"Who has "+target+"? Tell "+iface.ip,{direction,link,src,dst:BROADCAST});
      const request = send(node,iface,BROADCAST,"ARP request",target,direction,{senderIP:iface.ip,targetIP:target});
      if (request.reason) {
        log("arp-failed",id,request.why,{direction,link});
        return request;
      }
      const peer = request.match.d, remote = request.match.iface;
      dst = mac(peer.id,remote.link);
      remember(peer.id,remote.link,iface.ip,src,direction);
      log("arp-reply",peer.id,target+" is at "+dst,{direction,link:remote.link,src:dst,dst:src});
      const reply = send(peer,remote,src,"ARP reply",iface.ip,direction,{senderIP:target,targetIP:iface.ip});
      if (reply.reason) {
        log("arp-failed",id,reply.why,{direction,link});
        return reply;
      }
      remember(id,link,target,dst,direction);
    }
    return send(node,iface,dst,"IPv4",target,direction,packet,inspect);
  }
  function localBroadcast(node,iface,target,protocol,fields,inspect){
    const response=send(node,iface,BROADCAST,protocol,target,"local",fields,inspect);
    if(response.reason && (protocol!=="ARP probe" || response.reason!=="neighbor"))log("drop",node.id,response.why,{protocol,link:iface.link});
    return response;
  }
  return {resolve,log,result,sequence,control,localBroadcast,listen:fn=>{onFrame=fn;},guard:fn=>{beforeFrame=fn;}};
}
const api = {configure,end,mac,describe,mismatch,session,tables,advance,flush,simulation,MAC_AGE,ARP_AGE};
if (typeof module === "object" && module.exports) module.exports = api;
else root.ZGEthernet = api;
})(globalThis);
