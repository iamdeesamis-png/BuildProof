import argparse,json
from pathlib import Path
from .core import *
def load(p): return json.loads(Path(p).read_text(encoding="utf-8"))
def dump(p,x): Path(p).write_text(json.dumps(x,indent=2)+"\n",encoding="utf-8")
def main():
 p=argparse.ArgumentParser(prog="buildproof",description="Offline build reproducibility and provenance verifier")
 s=p.add_subparsers(dest="cmd",required=True)
 a=s.add_parser("fingerprint"); a.add_argument("archive")
 b=s.add_parser("verify-source"); b.add_argument("observed"); b.add_argument("expected")
 c=s.add_parser("recipe"); c.add_argument("recipe"); c.add_argument("--out",required=True)
 d=s.add_parser("toolchain"); d.add_argument("toolchain"); d.add_argument("--out",required=True)
 e=s.add_parser("validate"); e.add_argument("provenance")
 f=s.add_parser("compare"); f.add_argument("first"); f.add_argument("second")
 g=s.add_parser("inputs-diff"); g.add_argument("before"); g.add_argument("after")
 h=s.add_parser("correlate"); h.add_argument("--apkproof"); h.add_argument("--signproof"); h.add_argument("--dependencyproof"); h.add_argument("--out",required=True)
 i=s.add_parser("report"); i.add_argument("provenance"); i.add_argument("--correlations"); i.add_argument("--out",required=True)
 j=s.add_parser("verify-report"); j.add_argument("report")
 k=s.add_parser("audit-report"); k.add_argument("report"); k.add_argument("--audit",required=True)
 l=s.add_parser("verify-audit"); l.add_argument("audit")
 args=p.parse_args()
 try:
  if args.cmd=="fingerprint":
   print(json.dumps(fingerprint_source_archive(args.archive),indent=2)); return 0
  if args.cmd=="verify-source":
   r=verify_source_fingerprint(load(args.observed),load(args.expected)); print(json.dumps(r,indent=2)); return 0 if r["decision"]=="PASS" else 2
  if args.cmd=="recipe":
   x=inventory_recipe(load(args.recipe)); dump(args.out,x); print(json.dumps({"out":args.out,"recipe_sha256":sha256_text(canonical(x))})); return 0
  if args.cmd=="toolchain":
   x=inventory_toolchain(load(args.toolchain)); dump(args.out,x); print(json.dumps({"out":args.out,"toolchain_sha256":sha256_text(canonical(x))})); return 0
  if args.cmd=="validate":
   r=validate_provenance(load(args.provenance)); print(json.dumps(r,indent=2)); return 0
  if args.cmd=="compare":
   r=compare_builds(load(args.first),load(args.second)); print(json.dumps(r,indent=2)); return 0 if r["decision"]=="PASS" else 2
  if args.cmd=="inputs-diff":
   r=compare_inputs(load(args.before),load(args.after)); print(json.dumps(r,indent=2)); return 0 if not r["changed"] else 2
  if args.cmd=="correlate":
   r=correlate_evidence(load(args.apkproof) if args.apkproof else None,load(args.signproof) if args.signproof else None,load(args.dependencyproof) if args.dependencyproof else None)
   dump(args.out,r); print(json.dumps({"out":args.out,"count":r["count"],"read_only":True})); return 0
  if args.cmd=="report":
   r=build_report(load(args.provenance),load(args.correlations) if args.correlations else None); dump(args.out,r); print(json.dumps({"out":args.out,"verified":verify_report(r),"nondeterminism_flags":r["validation"]["nondeterminism"]["flag_count"]})); return 0
  if args.cmd=="verify-report":
   ok=verify_report(load(args.report)); print(json.dumps({"valid":ok})); return 0 if ok else 2
  if args.cmd=="audit-report":
   r=audit_report(load(args.report),args.audit); print(json.dumps(r)); return 0
  if args.cmd=="verify-audit":
   r=verify_chain(Path(args.audit).read_text(encoding="utf-8").splitlines()); print(json.dumps(r,indent=2)); return 0
 except (BuildProofError,OSError,ValueError,TypeError,KeyError) as ex:
  print(json.dumps({"valid":False,"error":type(ex).__name__,"message":str(ex)})); return 2
if __name__=="__main__": raise SystemExit(main())
