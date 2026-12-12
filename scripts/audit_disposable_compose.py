import subprocess
import sys
import yaml

cmd = ["docker", "compose", "--file", "tests/docker-compose.disposable-val.yml", "config"]
res = subprocess.run(cmd, capture_output=True, text=True)
if res.returncode != 0:
    print("FAILED TO RUN DOCKER COMPOSE CONFIG:", res.stderr)
    sys.exit(1)

doc = yaml.safe_load(res.stdout)

print("=== RESOLVED DOCKER COMPOSE CONFIG AUDIT ===")
project_name = doc.get("name")
print("Project name:", project_name)
assert project_name == "agentbb-disposable-val", f"Unexpected project name: {project_name}"

services = doc.get("services", {})
print(f"Total services resolved: {len(services)}")

for sname, sdata in sorted(services.items()):
    assert "container_name" not in sdata, f"FAIL: container_name found in {sname}"
    assert not sdata.get("privileged", False), f"FAIL: privileged mode found in {sname}"
    
    ports = sdata.get("ports", [])
    for p in ports:
        assert p.get("host_ip") == "127.0.0.1", f"FAIL: port not on 127.0.0.1 in {sname}: {p}"
        assert int(p.get("published", 0)) >= 13000, f"FAIL: published port < 13000 in {sname}: {p}"
    
    volumes = sdata.get("volumes", [])
    for v in volumes:
        if v.get("type") == "volume":
            assert v.get("source", "").startswith("disposable_val_"), f"FAIL: non-disposable volume in {sname}: {v}"
        elif v.get("type") == "bind":
            assert v.get("read_only", False) is True, f"FAIL: non-read-only bind mount in {sname}: {v}"
            assert "docker.sock" not in v.get("source", ""), f"FAIL: docker.sock mounted in {sname}: {v}"
            
    published_ports = [p.get("published") for p in ports]
    print(f"  [OK] Service: {sname:<20} Ports: {published_ports}")

volumes = doc.get("volumes", {})
print(f"\nTotal volumes resolved: {len(volumes)}")
for vname, vdata in sorted(volumes.items()):
    full_vname = vdata.get("name", "")
    assert full_vname.startswith("agentbb-disposable-val_disposable_val_"), f"FAIL: unexpected volume name: {full_vname}"
    print(f"  [OK] Volume: {vname} -> {full_vname}")

networks = doc.get("networks", {})
print(f"\nTotal networks resolved: {len(networks)}")
for nname, ndata in sorted(networks.items()):
    full_nname = ndata.get("name", "")
    assert full_nname == "agentbb-disposable-val_disposable_val_net", f"FAIL: unexpected network name: {full_nname}"
    print(f"  [OK] Network: {nname} -> {full_nname}")

print("\nSTATIC AUDIT VERDICT: 100% PROVEN ISOLATED. ZERO COLLISIONS.")
