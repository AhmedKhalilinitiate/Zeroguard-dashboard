"""Optional external oracle. Run from the repo root with NetworkX 3.4.2 and Node."""
import json
import random
import subprocess

import networkx as nx

# Feed identical, generated graph descriptions to the public model API and
# NetworkX. No production route or spanning-tree helper is used for expectations.
ENGINE = """
const m=require('./sim/engine.js');
const graphs=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
for(const {nodes,edges} of graphs){
 const layer2=m.blank('resilience'),layer3=m.blank('resilience');
 for(const {id,priority,online} of nodes){
  m.addDevice(layer2,{id,priority,online,role:'switch',zone:'IT'});
  m.addDevice(layer3,{id,online,role:'router',zone:'IT'});
 }
 m.addDevice(layer3,{id:'host',role:'server',zone:'IT'});
 m.addLink(layer3,{id:'stub',a:'r0',b:'host',routing:'advertise',cost:7});
 m.setInterface(layer3,'r0','stub',{ip:'198.51.100.1',prefix:24});
 for(const [i,link] of edges.entries()){
  const {id,a,b}=link;
  m.addLink(layer2,link);
  m.addLink(layer3,{...link,routing:'transit'});
  m.setInterface(layer3,a,id,{ip:'192.0.2.'+(4*i+1),prefix:30});
  m.setInterface(layer3,b,id,{ip:'192.0.2.'+(4*i+2),prefix:30});
 }
 const {ports}=m.controlPlane(layer2),{learned}=m.controlPlane(layer3);
 console.log(JSON.stringify({ports,learned}));
}
"""


def sample(rng):
    n = rng.randint(3, 9)
    nodes = [dict(id=f"r{i}", priority=rng.randrange(4) * 4096, online=rng.random() > .1)
             for i in range(n)]
    possible = [(a["id"], b["id"]) for a in nodes for b in nodes if a["id"] < b["id"]]
    rng.shuffle(possible)
    edges = [dict(id=f"e{i}", a=a, b=b, cost=rng.choice([1, 2, 3, 10, 50]), up=rng.random() > .15)
             for i, (a, b) in enumerate(possible[:rng.randint(n - 1, len(possible))])]
    rng.shuffle(nodes)
    return dict(nodes=nodes, edges=edges)


def check(example, actual):
    g = nx.Graph()
    rank = {d["id"]: (d["priority"], d["id"]) for d in example["nodes"]}
    g.add_nodes_from(d["id"] for d in example["nodes"] if d["online"])
    for e in example["edges"]:
        if e["up"] and e["a"] in g and e["b"] in g:
            g.add_edge(e["a"], e["b"], weight=e["cost"], link=e["id"])
    dist = nx.floyd_warshall(g)
    roots = {}
    for component in nx.connected_components(g):
        winner = min(component, key=rank.get)
        roots.update({v: winner for v in component})

    def parent(v, target, order):
        return min((w for w in g[v] if g[v][w]["weight"] + dist[w][target] == dist[v][target]),
                   key=order)

    assert len(actual["ports"]) == 2 * len(example["edges"])
    for row in actual["ports"]:
        v, w = row["device"], row["peer"]
        if not g.has_edge(v, w):
            assert row["state"] == "down"
            continue
        root = roots[v]
        assert row["root"] == root and row["distance"] == dist[v][root]
        if v != root and parent(v, root, rank.get) == w:
            role = "root"
        elif (dist[v][root], rank[v]) < (dist[w][root], rank[w]):
            role = "designated"
        else:
            role = "alternate"
        assert row["role"] == role
        assert row["state"] == ("discarding" if role == "alternate" else "forwarding")

    reachable = nx.node_connected_component(g, "r0") - {"r0"} if "r0" in g else set()
    learned = actual["learned"]
    assert {r["device"] for r in learned} == reachable and len(learned) == len(reachable)
    for row in learned:
        v = row["device"]
        first = parent(v, "r0", str)
        assert row["link"] == g[v][first]["link"]
        assert row["metric"] == dist[v]["r0"] + 7
        assert row["network"] == "198.51.100.0" and row["prefix"] == 24
    return len(actual["ports"]), len(learned)


if __name__ == "__main__":
    rng = random.Random(4182)
    graphs = [sample(rng) for _ in range(500)]
    out = subprocess.run(["node", "-e", ENGINE], text=True, input=json.dumps(graphs),
                         capture_output=True, check=True)
    data = [json.loads(line) for line in out.stdout.splitlines()]
    assert len(data) == len(graphs)
    counts = [check(expected, actual) for expected, actual in zip(graphs, data)]
    print(len(counts), "graphs,", sum(c[0] for c in counts), "port states,",
          sum(c[1] for c in counts), "learned routes passed")
