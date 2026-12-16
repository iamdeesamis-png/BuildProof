from __future__ import annotations
import hashlib,hmac,json,re
from pathlib import Path
from typing import Any

SCHEMA="BuildProof/1"
PROVENANCE_SCHEMA="BuildProofProvenance/1"
HEX=re.compile(r"^[0-9a-fA-F]{64}$")
class BuildProofError(ValueError): pass
class ProvenanceError(BuildProofError): pass
class ChainError(BuildProofError): pass

def canonical(value:Any)->str:
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)
def sha256_bytes(data:bytes)->str: return hashlib.sha256(data).hexdigest()
def sha256_text(text:str)->str: return sha256_bytes(text.encode("utf-8"))
def _valid_hash(v): return isinstance(v,str) and bool(HEX.fullmatch(v))
def redact(value:Any)->Any:
    if isinstance(value,dict):
        out={}
        for k,v in value.items():
            if re.search(r"(?i)(token|secret|password|credential|private.?key|api.?key|authorization)",str(k)):
                out[k]="[REDACTED]"
            elif re.search(r"(?i)(url|uri|source_location|repository)",str(k)):
                out[k]="[REDACTED-URL]" if isinstance(v,str) and v.lower().startswith(("http://","https://","git+","ssh:")) else _dependency_redact(v)
            elif re.search(r"(?i)(path|workspace|working_directory|build_directory)",str(k)):
                out[k]="[REDACTED-PATH]" if isinstance(v,str) and (v.startswith("/") or re.match(r"^[A-Za-z]:\\",v)) else redact(v)
            else: out[k]=redact(v)
        return out
    if isinstance(value,list): return [redact(x) for x in value]
    if isinstance(value,str):
        value=re.sub(r"(?<![A-Za-z0-9])/(?:home|tmp|workspace|Users)/[^\s\"']+", "[REDACTED-PATH]",value)
    return value

def fingerprint_source_archive(path:str|Path)->dict:
    p=Path(path)
    if not p.is_file(): raise BuildProofError("source archive is not a regular file")
    h=hashlib.sha256(); size=0
    with p.open("rb") as f:
        while True:
            block=f.read(1024*1024)
            if not block: break
            h.update(block); size+=len(block)
    return {"algorithm":"sha256","sha256":h.hexdigest(),"size_bytes":size,"file_name":p.name}

def verify_source_fingerprint(observed:dict,expected:dict)->dict:
    if not isinstance(observed,dict) or not isinstance(expected,dict): raise BuildProofError("source fingerprint objects required")
    a=observed.get("sha256"); b=expected.get("sha256")
    if not _valid_hash(a) or not _valid_hash(b): raise BuildProofError("source SHA-256 missing or malformed")
    return {"decision":"PASS" if hmac.compare_digest(a.lower(),b.lower()) else "BLOCKED",
            "observed_sha256":a.lower(),"expected_sha256":b.lower(),
            "size_match":observed.get("size_bytes")==expected.get("size_bytes") if "size_bytes" in expected else None}

def inventory_recipe(recipe:dict)->dict:
    if not isinstance(recipe,dict): raise BuildProofError("build recipe must be an object")
    required=("builder","steps","inputs","outputs")
    if any(k not in recipe for k in required): raise BuildProofError("recipe missing required fields")
    if not isinstance(recipe["builder"],str) or not recipe["builder"].strip(): raise BuildProofError("recipe builder missing")
    if not isinstance(recipe["steps"],list) or not recipe["steps"] or any(not isinstance(x,str) or not x.strip() for x in recipe["steps"]): raise BuildProofError("recipe steps must be non-empty strings")
    if not isinstance(recipe["inputs"],list) or not isinstance(recipe["outputs"],list): raise BuildProofError("recipe inputs/outputs must be lists")
    return {"builder":recipe["builder"],"steps":list(recipe["steps"]),
            "inputs":sorted(recipe["inputs"],key=canonical),"outputs":sorted(recipe["outputs"],key=canonical),
            "environment":recipe.get("environment",{}),"metadata":recipe.get("metadata",{})}

def inventory_toolchain(toolchain:dict)->dict:
    if not isinstance(toolchain,dict) or not isinstance(toolchain.get("tools"),list) or not toolchain["tools"]:
        raise BuildProofError("toolchain must contain a non-empty tools list")
    tools=[]
    for t in toolchain["tools"]:
        if not isinstance(t,dict) or not isinstance(t.get("name"),str) or not t["name"].strip():
            raise BuildProofError("toolchain tool name missing")
        version=t.get("version")
        tools.append({"name":t["name"],"version":str(version or ""),"pinned":bool(t.get("pinned") is True and version and str(version).lower() not in {"latest","stable","main","master","*","floating"}),
                      "digest":t.get("digest") if _valid_hash(t.get("digest")) else None})
    tools.sort(key=lambda x:x["name"].lower())
    return {"tools":tools,"platform":toolchain.get("platform","unknown"),"architecture":toolchain.get("architecture","unknown")}

def _normal_inputs(inputs):
    if not isinstance(inputs,list): raise BuildProofError("input manifest must be a list")
    out=[]
    for x in inputs:
        if not isinstance(x,dict) or not isinstance(x.get("name"),str) or not x["name"].strip() or not _valid_hash(x.get("sha256")):
            raise BuildProofError("each input requires name and SHA-256")
        out.append({"name":x["name"],"sha256":x["sha256"].lower(),"size_bytes":x.get("size_bytes")})
    names=[x["name"] for x in out]
    if len(names)!=len(set(names)): raise BuildProofError("duplicate input names in manifest")
    return out

def analyze_nondeterminism(recipe:dict,toolchain:dict,inputs:list)->dict:
    flags=[]
    if not isinstance(recipe,dict) or not isinstance(toolchain,dict): raise BuildProofError("recipe and toolchain objects required")
    serialized=canonical(recipe)
    if re.search(r"(?i)(timestamp|build_time|created_at|current_date)",serialized):
        flags.append({"code":"TIMESTAMP_INPUT","severity":"HIGH","detail":"Recipe contains time-dependent metadata or input."})
    if re.search(r'(?<![A-Za-z0-9])/(?:home|tmp|workspace|Users)/|[A-Za-z]:\\\\',serialized):
        flags.append({"code":"ABSOLUTE_PATH","severity":"MEDIUM","detail":"Recipe contains an absolute host path."})
    names=[x.get("name") for x in inputs if isinstance(x,dict)]
    if names!=sorted(names):
        flags.append({"code":"UNSTABLE_INPUT_ORDER","severity":"MEDIUM","detail":"Input manifest is not lexically ordered."})
    tools=toolchain.get("tools",[]) if isinstance(toolchain,dict) else []
    for t in tools:
        if isinstance(t,dict) and (t.get("pinned") is not True or not t.get("version")):
            flags.append({"code":"UNPINNED_TOOLCHAIN","severity":"HIGH","detail":"A toolchain version is not explicitly pinned.","tool":t.get("name","unknown")})
    env=recipe.get("environment",{}) if isinstance(recipe,dict) else {}
    if isinstance(env,dict) and env.get("network_access") is True:
        flags.append({"code":"NETWORK_DEPENDENT_BUILD","severity":"HIGH","detail":"Recipe declares network-dependent build behavior."})
    return {"flags":flags,"flag_count":len(flags),"deterministic_inputs":len(flags)==0}

def compare_inputs(before:list,after:list)->dict:
    a=_normal_inputs(before); b=_normal_inputs(after)
    ai={x["name"]:x for x in a}; bi={x["name"]:x for x in b}
    added=[bi[n] for n in sorted(bi.keys()-ai.keys())]
    removed=[ai[n] for n in sorted(ai.keys()-bi.keys())]
    changed=[{"name":n,"before":ai[n]["sha256"],"after":bi[n]["sha256"]} for n in sorted(ai.keys()&bi.keys()) if ai[n]["sha256"]!=bi[n]["sha256"]]
    return {"changed":bool(added or removed or changed),"added":added,"removed":removed,"content_changed":changed}

def compare_builds(first:dict,second:dict)->dict:
    if not isinstance(first,dict) or not isinstance(second,dict): raise BuildProofError("build records must be objects")
    for r in (first,second):
        for field in ("source_sha256","recipe_sha256","toolchain_sha256","output_sha256"):
            if not _valid_hash(r.get(field)): raise BuildProofError("build record "+field+" missing or malformed")
        if "inputs" not in r: raise BuildProofError("build record input manifest missing")
        _normal_inputs(r["inputs"])
    source_match=hmac.compare_digest(first["source_sha256"].lower(),second["source_sha256"].lower())
    recipe_match=hmac.compare_digest(first["recipe_sha256"].lower(),second["recipe_sha256"].lower())
    toolchain_match=hmac.compare_digest(first["toolchain_sha256"].lower(),second["toolchain_sha256"].lower())
    input_result=compare_inputs(first["inputs"],second["inputs"])
    output_match=hmac.compare_digest(first["output_sha256"].lower(),second["output_sha256"].lower())
    return {"reproducible":bool(source_match and recipe_match and toolchain_match and not input_result["changed"] and output_match),
      "source_match":source_match,"recipe_match":recipe_match,"toolchain_match":toolchain_match,
      "inputs":input_result,"output_match":output_match,
      "decision":"PASS" if source_match and recipe_match and toolchain_match and not input_result["changed"] and output_match else "BLOCKED"}

def validate_provenance(prov:dict)->dict:
    if not isinstance(prov,dict) or prov.get("schema")!=PROVENANCE_SCHEMA: raise ProvenanceError("unsupported provenance schema")
    required=("source_sha256","recipe","toolchain","inputs","output_sha256","builder")
    if any(k not in prov for k in required): raise ProvenanceError("provenance missing required field")
    if not _valid_hash(prov["source_sha256"]) or not _valid_hash(prov["output_sha256"]): raise ProvenanceError("source/output SHA-256 malformed")
    if not isinstance(prov["builder"],str) or not prov["builder"].strip(): raise ProvenanceError("builder identity missing")
    recipe=inventory_recipe(prov["recipe"]); toolchain=inventory_toolchain(prov["toolchain"]); inputs=_normal_inputs(prov["inputs"])
    if recipe["builder"] != prov["builder"]: raise ProvenanceError("provenance builder differs from recipe builder")
    recipe_inputs=_normal_inputs(recipe["inputs"])
    if sorted(recipe_inputs,key=lambda x:x["name"]) != sorted(inputs,key=lambda x:x["name"]):
        raise ProvenanceError("recipe input manifest differs from provenance input manifest")
    return {"valid":True,"source_sha256":prov["source_sha256"].lower(),"output_sha256":prov["output_sha256"].lower(),
            "recipe_sha256":sha256_text(canonical(recipe)),"toolchain_sha256":sha256_text(canonical(toolchain)),
            "input_manifest_sha256":sha256_text(canonical(sorted(inputs,key=lambda x:x["name"]))),
            "nondeterminism":analyze_nondeterminism(prov["recipe"],prov["toolchain"],prov["inputs"])}

def make_build_record(prov:dict)->dict:
    v=validate_provenance(prov)
    return {"source_sha256":v["source_sha256"],"recipe_sha256":v["recipe_sha256"],"toolchain_sha256":v["toolchain_sha256"],
            "inputs":_normal_inputs(prov["inputs"]),"output_sha256":v["output_sha256"],"nondeterminism":v["nondeterminism"]}

def correlate_apkproof(report:dict)->dict:
    if not isinstance(report,dict) or not _valid_hash(report.get("sha256")): raise BuildProofError("ApkProof report SHA-256 missing")
    return {"source":"ApkProof","artifact_sha256":report["sha256"].lower(),"zip_valid":report.get("zip_valid"),
            "signer_verified":(report.get("signer") or {}).get("verified") if isinstance(report.get("signer"),dict) else None,
            "dependency_coverage":"NOT_PROVIDED_BY_APKPROOF"}
def correlate_signproof(verdict:dict)->dict:
    if not isinstance(verdict,dict) or verdict.get("schema")!="SignProofVerdict/1": raise BuildProofError("invalid SignProof verdict schema")
    h=verdict.get("evidence_sha256")
    if not _valid_hash(h): raise BuildProofError("SignProof evidence digest missing")
    return {"source":"SignProof","evidence_sha256":h.lower(),"decision":verdict.get("decision"),"dependency_coverage":"NOT_PROVIDED_BY_SIGNPROOF"}
def _dependency_redact(value):
    if isinstance(value,dict):
        out={}
        for k,v in value.items():
            if re.search(r"(?i)(token|secret|password|credential|private.?key|api.?key|authorization)",str(k)): out[k]="[REDACTED]"
            elif re.search(r"(?i)(url|resolved|source_url|repository)",str(k)):
                out[k]="[REDACTED-URL]" if isinstance(v,str) and v.lower().startswith(("http://","https://","git+","ssh:")) else _dependency_redact(v)
            else: out[k]=_dependency_redact(v)
        return out
    if isinstance(value,list): return [_dependency_redact(x) for x in value]
    return value
def correlate_dependencyproof(report:dict)->dict:
    if not isinstance(report,dict) or report.get("schema")!="DependencyProof/1": raise BuildProofError("invalid DependencyProof report schema")
    report_body={k:v for k,v in report.items() if k!="report_sha256"}
    report_digest=sha256_text(canonical(_dependency_redact(report_body)))
    if not hmac.compare_digest(str(report.get("report_sha256","")),report_digest): raise BuildProofError("DependencyProof report digest mismatch")
    sb=report.get("sbom")
    if not isinstance(sb,dict) or sb.get("schema")!="DependencyProofSBOM/1": raise BuildProofError("DependencyProof SBOM missing")
    body={k:v for k,v in sb.items() if k!="content_sha256"}
    expected=sha256_text(canonical(body))
    if not hmac.compare_digest(str(sb.get("content_sha256","")),expected): raise BuildProofError("DependencyProof SBOM digest mismatch")
    return {"source":"DependencyProof","report_sha256":report_digest,"sbom_sha256":expected,"component_count":len(sb.get("components",[])),
            "policy_decision":(report.get("policy") or {}).get("decision") if isinstance(report.get("policy"),dict) else None}
def correlate_evidence(apkproof=None,signproof=None,dependencyproof=None)->dict:
    out=[]
    if apkproof is not None: out.append(correlate_apkproof(apkproof))
    if signproof is not None: out.append(correlate_signproof(signproof))
    if dependencyproof is not None: out.append(correlate_dependencyproof(dependencyproof))
    return {"references":out,"count":len(out),"read_only":True}

def build_report(provenance:dict,correlations:dict|None=None)->dict:
    validation=validate_provenance(provenance)
    report={"schema":SCHEMA,"provenance":redact(provenance),"validation":validation,
            "correlations":redact(correlations or {"references":[],"count":0,"read_only":True})}
    report=redact(report); report["report_sha256"]=sha256_text(canonical(report)); return report
def verify_report(report:dict)->bool:
    if not isinstance(report,dict) or report.get("schema")!=SCHEMA: return False
    body={k:v for k,v in report.items() if k!="report_sha256"}
    return hmac.compare_digest(str(report.get("report_sha256","")),sha256_text(canonical(body)))
def verify_chain(lines:list[str])->dict:
    prev="0"*64
    for n,line in enumerate(lines,1):
        try: row=json.loads(line)
        except Exception as e: raise ChainError("malformed audit JSON line "+str(n)) from e
        if row.get("seq")!=n or row.get("prev_hash")!=prev: raise ChainError("audit sequence/previous hash mismatch")
        expected=sha256_text(prev+canonical({k:v for k,v in row.items() if k!="hash"}))
        if not hmac.compare_digest(str(row.get("hash","")),expected): raise ChainError("audit hash mismatch")
        prev=row["hash"]
    return {"valid":True,"entries":len(lines),"last_hash":prev}
class AuditLog:
    def __init__(self,path): self.path=Path(path)
    def append(self,event):
        lines=self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else []
        chain=verify_chain(lines); row={"seq":len(lines)+1,"prev_hash":chain["last_hash"],"event":redact(event)}
        row["hash"]=sha256_text(row["prev_hash"]+canonical(row)); self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.path.open("a",encoding="utf-8") as f: f.write(canonical(row)+chr(10))
        return {"seq":row["seq"],"hash":row["hash"]}
    def verify(self): return verify_chain(self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else [])
def audit_report(report,path):
    if not verify_report(report): raise BuildProofError("report digest invalid")
    return AuditLog(path).append({"event":"BUILD_EVIDENCE_REPORT","report_sha256":report["report_sha256"],"report":report})
