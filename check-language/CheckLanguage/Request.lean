import Lean.Data.Json
import CheckLanguage.Elaborate

/-! What the app sends and gets back, as JSON. Lean's own reader and writer are used, so this
part is outside the proofs: the app runs the interpreter as a process of its own (CHK-03). -/

namespace CheckLanguage

open Lean (Json)

/-- The most values a list may hold, and the most characters a text may. -/
def maxItems : Nat := 10000
def maxText : Nat := 4096

def Scalar.read : (s : Scalar) → Json → Option s.denote
  | .bool, .bool value => some value
  | .number, .num value => if value.exponent == 0 then some value.mantissa else none
  | .text, .str value => if value.length ≤ maxText then some value else none
  | _, _ => none

def Ty.read : (t : Ty) → Json → Option t.denote
  | .one s, value => s.read value
  | .many s, .arr values =>
    if values.size ≤ maxItems then values.toList.mapM s.read else none
  | .many _, _ => none

/-- The facts of a snapshot. One of another shape than asked for counts as not read. -/
def factsOf (values : Json) : Facts := fun t name => do t.read (← (values.getObjVal? name).toOption)

def Shape.of (type : String) (choices : List String) : Option Shape :=
  match type with
  | "boolean" => some .bool
  | "number" => some .number
  | "text" => some .text
  | "choice" => some (.choice choices)
  | "version" => some .version
  | _ => none

def Entry.of (json : Json) : Except String Entry := do
  let name ← json.getObjValAs? String "name"
  let type ← json.getObjValAs? String "type"
  let many ← json.getObjValAs? Bool "many"
  let choices ← json.getObjValAs? (Array String) "choices"
  let some shape := Shape.of type choices.toList | throw "type"
  return ⟨name, shape, many⟩

def Refusal.json (refusal : Refusal) : Json :=
  .mkObj [("refused", .mkObj [("code", refusal.code), ("line", refusal.place.line),
    ("column", refusal.place.column), ("about", refusal.about)])]

def names (found : List String) : Json := .arr (found.toArray.map .str)

def Verdict.json (check : Check) : Verdict → Json
  | .vulnerable => .mkObj [("verdict", "vulnerable")]
  | .ok => .mkObj [("verdict", "ok")]
  | .unknown why =>
    -- In the order the check names them, each once: a walk repeats its reasons for every item.
    let unread := check.condition.facts.eraseDups.filter (why.contains <| .fact ·)
    .mkObj [("verdict", "unknown"), ("unread", names unread)]

/-- The first fact whose value is of another shape than its entry says, or over the limits. -/
def unfit (catalog : List Entry) (values : Json) : Option String :=
  (catalog.find? fun entry =>
    match values.getObjVal? entry.name, entry.shape.scalar with
    | .ok value, some scalar =>
      if entry.many then (Ty.many scalar |>.read value).isNone
      else (Ty.one scalar |>.read value).isNone
    | _, _ => false).map (·.name)

/-- Answers one request: `source` and `catalog`, and `facts` when a verdict is wanted. -/
def answer (request : String) : Except String Json := do
  let json ← Json.parse request
  let source ← json.getObjValAs? String "source"
  let catalog ← (← json.getObjVal? "catalog").getArr? >>= (·.toList.mapM Entry.of)
  match admit catalog source, json.getObjVal? "facts" with
  | .error refusal, _ => return refusal.json
  | .ok check, .error _ => return .mkObj [("named", names check.condition.facts.eraseDups)]
  | .ok check, .ok values =>
    if let some name := unfit catalog values then return .mkObj [("unfit", name)]
    return (judge check (factsOf values)).json check

end CheckLanguage
