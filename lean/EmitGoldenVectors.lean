import Vendor.ConstellationCoreSingle
import QuicheCodeCert.Spec.VectorSchema

open ConstellationCore.WireJson
open QuicheCodeCert.Spec.VectorSchema

def renderVector (v : GoldenVector) : String :=
  jObj [
    jField "id" (jStr v.id),
    jField "category" (jStr v.category),
    jField "a" (jNat v.a),
    jField "b" (jNat v.b),
    jField "c" (jNat v.c),
    jField "expected_ok" (jBool v.expectedOk),
    jField "note" (jStr v.note)
  ]

def renderGoldenVectorsJson : String :=
  let rows := allGoldenVectors.map renderVector
  "{\n" ++
  "  \"schema_version\": \"quiche-golden-vectors-v1\",\n" ++
  "  \"upstream_target\": \"cloudflare/quiche@0.30.2\",\n" ++
  "  \"total_vectors\": " ++ jNat allGoldenVectors.length ++ ",\n" ++
  "  \"accept_vectors\": " ++ jNat (countExpected true allGoldenVectors) ++ ",\n" ++
  "  \"reject_vectors\": " ++ jNat (countExpected false allGoldenVectors) ++ ",\n" ++
  "  \"vectors\": [\n" ++
  String.intercalate ",\n" (rows.map (fun r => "    " ++ r)) ++ "\n" ++
  "  ]\n" ++
  "}\n"

def main (args : List String) : IO Unit := do
  let out := renderGoldenVectorsJson
  match args with
  | ["--stdout"] => IO.print out
  | ["--write", path] => IO.FS.writeFile path out
  | [] => IO.print out
  | _ => IO.eprintln "usage: emit_golden_vectors [--stdout | --write <path>]"
