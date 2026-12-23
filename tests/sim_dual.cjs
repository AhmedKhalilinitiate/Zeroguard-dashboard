const test=require("node:test"),assert=require("node:assert/strict"),d=require("../sim/dual");
const good={...d.preset(),ipv6:"scoped",reverse:"2001:db8:10::/64"};
const check=edits=>d.run({...good,...edits}).checks;
test("dual stack requires distinct forward and reverse paths plus both Gate denials",()=>{
 const start=d.run(d.preset());
 assert.deepEqual(start.checks.map(c=>c.pass),[true,true,true,false,false]);
 assert.equal(start.checks[3].reason,"return");
 assert.ok(start.checks[3].events.includes("SYN delivered to 2001:db8:30::80"));
 const open=check({ipv6:"open"});
 assert.equal(open[4].reason,"delivered");assert.equal(open[4].pass,false);
 assert.ok(d.run(good).pass);
 for(const family of ["ipv4","ipv6"])for(const mode of ["open","deny"])
  assert.equal(d.run({...good,[family]:mode}).pass,false);
 assert.deepEqual(check({v4return:"missing"}).map(c=>c.pass),[true,false,true,true,true]);
 assert.deepEqual(check({transit:"down"}).map(c=>c.pass),[true,false,true,false,true]);
});
test("dual stack rejects malformed, overlapping, unaligned or out-of-scope configuration",()=>{
 for(const s of ["",null,1,":",":::","1:::1","1::1::2","1:2:3:4:5:6:7:8::","1:2:3","g::1","::00000","::ffff:192.0.2.1","fe80::1%1"])
  assert.throws(()=>d.parse(s),String(s));
 for(const s of ["::/129","::/-1","::/00","::/1/2","::/","::1/64","2001:db8::"])assert.throws(()=>d.prefix(s));
 for(const patch of [{lan:"2001:db8:30::/64"},{lan:"2001:db8:20::/64"},{lan:"2001:db8::/56"},
 {server:"2001:db8:30::1"},{server:"::1"},{forward:"::/0"},{limit:"64"},{limit:256},{limit:0},{ra:true},{extra:true}])
  assert.throws(()=>d.run({...good,...patch}));
});
test("IPv6 canonical form, longest leftmost compression and partial-bit route match",()=>{
 for(const s of ["::","::1","2001:db8::","1::2:0:0:3:4","1:2:3:4:5:6:0:8"])assert.equal(d.format(d.parse(s)),s);
 assert.ok(d.prefix("2001:db8::/33").contains(d.parse("2001:db8:7fff::")));
 assert.ok(!d.prefix("2001:db8::/33").contains(d.parse("2001:db8:8000::")));
 assert.ok(check({forward:good.server+"/128"})[3].pass);
 assert.equal(check({forward:"2001:db8:30::81/128"})[3].reason,"route");
});
test("RA validation, independent default lifetime and DAD precede forwarding",()=>{
 for(const ra of ["badHop","silent","noAuto","duplicate","zeroLifetime"]){
  const r=check({ra});assert.deepEqual(r.map(x=>x.pass),[false,true,true,false,false]);
  assert.equal(!!r[0].host,ra==="zeroLifetime");
  assert.ok(!r[3].events.some(e=>e.startsWith("SYN ")));
 }
});
test("hop and neighbor failures cannot masquerade as a Gate denial",()=>{
 for(const limit of [1,2])assert.equal(check({limit})[3].reason,"hop");
 assert.equal(check({limit:1})[4].pass,false);assert.ok(check({limit:3})[3].pass);
 for(const nd of ["gateway","transit","server","return"]){
  const r=check({nd,ipv6:"open"});
  assert.equal(r[4].pass,false);assert.equal(r[3].reason,nd==="return"?"return":"neighbor");
  assert.ok(r[3].events.some(s=>s.includes("INCOMPLETE")));
 }
});
