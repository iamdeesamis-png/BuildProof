import copy,json,random,subprocess,sys,tempfile,unittest
from pathlib import Path
from buildproof.core import *
ROOT=Path(__file__).parent
def load(p): return json.loads((ROOT/p).read_text())
def prov(): return load("fixtures/provenance.json")
def record(p=None): return make_build_record(p or prov())
class BuildProofTests(unittest.TestCase):
 def test_source_archive_fingerprint(self):
  f=fingerprint_source_archive(ROOT/"fixtures/source-archive.txt")
  self.assertEqual(f["sha256"],sha256_bytes((ROOT/"fixtures/source-archive.txt").read_bytes()))
  self.assertGreater(f["size_bytes"],0)
 def test_source_fingerprint_match(self):
  f=fingerprint_source_archive(ROOT/"fixtures/source-archive.txt")
  self.assertEqual(verify_source_fingerprint(f,f)["decision"],"PASS")
 def test_source_mismatch_blocked(self):
  a=fingerprint_source_archive(ROOT/"fixtures/source-archive.txt"); b=dict(a,sha256="0"*64)
  self.assertEqual(verify_source_fingerprint(a,b)["decision"],"BLOCKED")
 def test_malformed_source_hash_rejected(self):
  with self.assertRaises(BuildProofError): verify_source_fingerprint({"sha256":"bad"},{"sha256":"a"*64})
 def test_recipe_inventory(self):
  r=inventory_recipe(load("fixtures/recipe.json"))
  self.assertEqual(r["builder"],"synthetic-builder"); self.assertEqual(len(r["steps"]),2)
 def test_recipe_missing_steps_rejected(self):
  with self.assertRaises(BuildProofError): inventory_recipe({"builder":"x","inputs":[],"outputs":[]})
 def test_toolchain_inventory(self):
  t=inventory_toolchain(load("fixtures/toolchain.json"))
  self.assertEqual(len(t["tools"]),2); self.assertTrue(all(x["pinned"] for x in t["tools"]))
 def test_toolchain_bad_shape_rejected(self):
  with self.assertRaises(BuildProofError): inventory_toolchain({"tools":[{"version":"1"}]})
 def test_latest_toolchain_is_not_pinned(self):
  t=inventory_toolchain({"tools":[{"name":"compiler","version":"latest","pinned":True}]})
  self.assertFalse(t["tools"][0]["pinned"])
 def test_provenance_valid(self):
  self.assertTrue(validate_provenance(prov())["valid"])
 def test_malformed_provenance_rejected(self):
  with self.assertRaises(ProvenanceError): validate_provenance(load("fixtures/malformed-provenance.json"))
 def test_missing_provenance_schema_rejected(self):
  with self.assertRaises(ProvenanceError): validate_provenance({})
 def test_recipe_input_manifest_mismatch_rejected(self):
  p=prov(); p["recipe"]["inputs"]=[]
  with self.assertRaises(ProvenanceError): validate_provenance(p)
 def test_input_hash_malformed_rejected(self):
  p=prov(); p["inputs"][0]["sha256"]="bad"
  with self.assertRaises(BuildProofError): validate_provenance(p)
 def test_builder_identity_mismatch_rejected(self):
  p=prov(); p["builder"]="other-builder"
  with self.assertRaises(ProvenanceError): validate_provenance(p)
 def test_duplicate_input_names_rejected(self):
  x=[{"name":"same","sha256":"a"*64},{"name":"same","sha256":"b"*64}]
  with self.assertRaises(BuildProofError): compare_inputs(x,[])
 def test_recipe_drift_detected(self):
  a=record(); p=prov(); p["recipe"]["steps"].append("extra step"); b=record(p)
  self.assertFalse(compare_builds(a,b)["recipe_match"])
 def test_toolchain_drift_detected(self):
  a=record(); p=prov(); p["toolchain"]=load("fixtures/toolchain-drift.json"); b=record(p)
  self.assertFalse(compare_builds(a,b)["toolchain_match"])
 def test_reproducible_build_match(self):
  a=record(); b=copy.deepcopy(a)
  self.assertEqual(compare_builds(a,b)["decision"],"PASS")
 def test_incomplete_build_records_rejected(self):
  with self.assertRaises(BuildProofError): compare_builds({"output_sha256":"a"*64},{"output_sha256":"a"*64})
 def test_non_reproducible_output_detected(self):
  a=record(); b=copy.deepcopy(a); b["output_sha256"]="9"*64
  r=compare_builds(a,b); self.assertFalse(r["output_match"]); self.assertEqual(r["decision"],"BLOCKED")
 def test_source_change_detected(self):
  a=record(); b=copy.deepcopy(a); b["source_sha256"]="9"*64
  self.assertFalse(compare_builds(a,b)["source_match"])
 def test_input_add_remove_and_change(self):
  a=load("fixtures/inputs-before.json"); b=load("fixtures/inputs-after.json")
  r=compare_inputs(a,b); self.assertTrue(r["changed"])
  self.assertEqual(len(r["added"]),1); self.assertEqual(len(r["content_changed"]),1)
 def test_input_order_normalized_for_comparison(self):
  a=load("fixtures/inputs-before.json"); self.assertFalse(compare_inputs(a,list(reversed(a)))["changed"])
 def test_malformed_input_rejected(self):
  with self.assertRaises(BuildProofError): compare_inputs([{"name":"x","sha256":"bad"}],[])
 def test_nondeterminism_timestamp(self):
  r=validate_provenance(load("fixtures/provenance-nondeterministic.json"))
  self.assertIn("TIMESTAMP_INPUT",{x["code"] for x in r["nondeterminism"]["flags"]})
 def test_nondeterminism_absolute_path(self):
  r=validate_provenance(load("fixtures/provenance-nondeterministic.json"))
  self.assertIn("ABSOLUTE_PATH",{x["code"] for x in r["nondeterminism"]["flags"]})
 def test_nondeterminism_unpinned_toolchain(self):
  r=validate_provenance(load("fixtures/provenance-nondeterministic.json"))
  self.assertIn("UNPINNED_TOOLCHAIN",{x["code"] for x in r["nondeterminism"]["flags"]})
 def test_nondeterminism_unstable_order(self):
  r=validate_provenance(load("fixtures/provenance-nondeterministic.json"))
  self.assertIn("UNSTABLE_INPUT_ORDER",{x["code"] for x in r["nondeterminism"]["flags"]})
 def test_apkproof_correlation(self):
  r=correlate_apkproof({"sha256":"a"*64,"zip_valid":True,"signer":{"verified":True}})
  self.assertEqual(r["source"],"ApkProof")
 def test_signproof_correlation(self):
  r=correlate_signproof({"schema":"SignProofVerdict/1","evidence_sha256":"b"*64,"decision":"ALLOW"})
  self.assertEqual(r["decision"],"ALLOW")
 def test_dependencyproof_correlation(self):
  r=correlate_dependencyproof(load("../DependencyProof/examples/dependency-report.json"))
  self.assertGreater(r["component_count"],0)
 def test_dependencyproof_tamper_rejected(self):
  d=load("../DependencyProof/examples/dependency-report.json"); d["sbom"]["components"][0]["version"]="9.9"
  with self.assertRaises(BuildProofError): correlate_dependencyproof(d)
 def test_dependencyproof_report_tamper_rejected(self):
  d=load("../DependencyProof/examples/dependency-report.json"); d["policy"]["decision"]="PASS"
  with self.assertRaises(BuildProofError): correlate_dependencyproof(d)
 def test_invalid_signproof_rejected(self):
  with self.assertRaises(BuildProofError): correlate_signproof({})
 def test_correlation_readonly(self):
  r=correlate_evidence({"sha256":"a"*64},{"schema":"SignProofVerdict/1","evidence_sha256":"b"*64},load("../DependencyProof/examples/dependency-report.json"))
  self.assertTrue(r["read_only"]); self.assertEqual(r["count"],3)
 def test_report_digest_and_redaction(self):
  p=prov(); p["recipe"]["metadata"]["working_directory"]="/home/private/project"
  r=build_report(p); self.assertTrue(verify_report(r)); self.assertNotIn("/home/private",json.dumps(r))
 def test_report_tamper_detected(self):
  r=build_report(prov()); r["validation"]["valid"]=False
  self.assertFalse(verify_report(r))
 def test_audit_chain_tamper(self):
  with tempfile.TemporaryDirectory() as d:
   log=AuditLog(Path(d)/"audit.jsonl"); log.append({"secret":"not-visible","event":"build"})
   self.assertTrue(log.verify()["valid"])
   f=Path(d)/"audit.jsonl"; f.write_text(f.read_text().replace('"event":"build"','"event":"altered"'))
   with self.assertRaises(ChainError): log.verify()
 def test_report_hash_chained(self):
  r=build_report(prov())
  with tempfile.TemporaryDirectory() as d:
   self.assertEqual(audit_report(r,Path(d)/"audit.jsonl")["seq"],1)
 def test_cli_fingerprint(self):
  c=subprocess.run([sys.executable,"-m","buildproof","fingerprint","fixtures/source-archive.txt"],cwd=ROOT,capture_output=True,text=True)
  self.assertEqual(c.returncode,0,c.stdout+c.stderr); self.assertTrue(json.loads(c.stdout)["sha256"])
 def test_cli_validate_report(self):
  with tempfile.TemporaryDirectory() as d:
   out=Path(d)/"report.json"; src=Path(d)/"prov.json"; src.write_text(json.dumps(prov()))
   c=subprocess.run([sys.executable,"-m","buildproof","report",str(src),"--out",str(out)],cwd=ROOT,capture_output=True,text=True)
   self.assertEqual(c.returncode,0,c.stdout+c.stderr)
   v=subprocess.run([sys.executable,"-m","buildproof","verify-report",str(out)],cwd=ROOT,capture_output=True,text=True)
   self.assertEqual(v.returncode,0,v.stdout+v.stderr)
 def test_cli_compare(self):
  with tempfile.TemporaryDirectory() as d:
   a=Path(d)/"a.json"; b=Path(d)/"b.json"; a.write_text(json.dumps(record()))
   x=record(); x["output_sha256"]="9"*64; b.write_text(json.dumps(x))
   c=subprocess.run([sys.executable,"-m","buildproof","compare",str(a),str(b)],cwd=ROOT,capture_output=True,text=True)
   self.assertEqual(c.returncode,2,c.stdout+c.stderr)
 def test_fuzz_provenance_types(self):
  rng=random.Random(20261216)
  for _ in range(100):
   x={"schema":PROVENANCE_SCHEMA,"source_sha256":rng.choice([None,[],1,"bad"]),"output_sha256":"bad","builder":None,"recipe":rng.choice([None,{},[]]),"toolchain":rng.choice([None,{},[]]),"inputs":rng.choice([None,{},[]])}
   with self.assertRaises(BuildProofError): validate_provenance(x)
 def test_fuzz_input_manifests(self):
  rng=random.Random(88)
  for _ in range(100):
   x=rng.choice([None,{},[None],[{"name":None,"sha256":"z"}],[{"name":"x","sha256":"1"}]])
   with self.assertRaises(BuildProofError): compare_inputs(x,[])
if __name__=="__main__": unittest.main(verbosity=2)
