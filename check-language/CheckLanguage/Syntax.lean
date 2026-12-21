import CheckLanguage.Tokens

/-! Reads a check as it is written. The grammar is in docs/design/check-language.md. -/

namespace CheckLanguage

/-- A value written in a check. -/
inductive Literal where
  | bool (value : Bool)
  | number (value : Int)
  | text (value : String)
  deriving DecidableEq, Repr

def Literal.shown : Literal → String
  | .bool value => toString value
  | .number value => toString value
  | .text value => s!"\"{value}\""

inductive Comparison where
  | eq | ne | lt | le | gt | ge
  deriving DecidableEq, Repr

inductive Walk where
  | any | all
  deriving DecidableEq, Repr

/-- An expression as written. Each part keeps where it starts. -/
inductive Written where
  | fact (place : Place) (name : String)
  | name (place : Place) (name : String)
  | const (place : Place) (value : Bool)
  | unknown (place : Place)
  | not (place : Place) (a : Written)
  | and (place : Place) (a b : Written)
  | or (place : Place) (a b : Written)
  | compare (place : Place) (how : Comparison) (a : Written) (value : Literal)
  | among (place : Place) (a : Written) (values : List Literal)
  | walk (place : Place) (how : Walk) (list : Written) (item : String) (body : Written)
  | bits (place : Place) (a : Written) (mask : Nat)

def Written.place : Written → Place
  | .fact p _ | .name p _ | .const p _ | .unknown p | .not p _ | .and p _ _ | .or p _ _
  | .compare p _ _ _ | .among p _ _ | .walk p _ _ _ _ | .bits p _ _ => p

/-- A named value before the condition. -/
structure Named where
  place : Place
  name : String
  value : Written

structure Program where
  names : List Named
  condition : Written

/-- The most levels of parentheses, `!` and lambdas inside each other. -/
def maxDepth : Nat := 32

/-- Words that cannot name a value. `param` is kept for shapes of checks (#99). -/
def reserved : List String := ["let", "in", "true", "false", "unknown", "fact", "param"]

private abbrev Reads (α : Type) := List Placed → Except Refusal (α × List Placed)

private def unexpected (left : List Placed) : Refusal :=
  match left with
  | [] => { code := "unexpected", about := Token.finish.shown }
  | p :: _ => { code := "unexpected", place := p.place, about := p.token.shown }

private def next : List Placed → Placed
  | [] => ⟨.finish, {}⟩
  | p :: _ => p

private def sign (symbol : String) (left : List Placed) : Except Refusal (List Placed) :=
  if (next left).token == .sign symbol then .ok left.tail else .error (unexpected left)

private def newName : Reads (Place × String) := fun left =>
  let p := next left
  match p.token with
  | .word name =>
    if reserved.contains name then .error { code := "reserved", place := p.place, about := name }
    else .ok ((p.place, name), left.tail)
  | _ => .error (unexpected left)

private def literal : Reads Literal := fun left =>
  match left with
  | ⟨.word "true", _⟩ :: left => .ok (.bool true, left)
  | ⟨.word "false", _⟩ :: left => .ok (.bool false, left)
  | ⟨.number n, _⟩ :: left => .ok (.number n, left)
  | ⟨.sign "-", _⟩ :: ⟨.number n, _⟩ :: left => .ok (.number (-n), left)
  | ⟨.text t, _⟩ :: left => .ok (.text t, left)
  | _ => .error (unexpected left)

/-- The rest of `[a, b, c]` after its first value. -/
private def literals : (fuel : Nat) → Reads (List Literal)
  | 0, left => .error (unexpected left)
  | fuel + 1, left => do
    if (next left).token == .sign "]" then return ([], left.tail)
    let (value, left) ← literal (← sign "," left)
    let (more, left) ← literals fuel left
    return (value :: more, left)

private def comparison : Token → Option Comparison
  | .sign "==" => some .eq
  | .sign "!=" => some .ne
  | .sign "<" => some .lt
  | .sign "<=" => some .le
  | .sign ">" => some .gt
  | .sign ">=" => some .ge
  | _ => none

/- One function for each rule of the grammar. `fuel` goes down with every call, so they end;
`program` gives enough for any check within `maxDepth`. `depth` counts the levels left. -/
mutual

private def either : (fuel depth : Nat) → Reads Written
  | 0, _, left => .error (unexpected left)
  | fuel + 1, depth, left => do
    let (a, left) ← both fuel depth left
    moreEither fuel depth a left

private def moreEither : (fuel depth : Nat) → Written → Reads Written
  | 0, _, _, left => .error (unexpected left)
  | fuel + 1, depth, a, left => do
    let p := next left
    if p.token != .sign "||" then return (a, left)
    let (b, left) ← both fuel depth left.tail
    moreEither fuel depth (.or p.place a b) left

private def both : (fuel depth : Nat) → Reads Written
  | 0, _, left => .error (unexpected left)
  | fuel + 1, depth, left => do
    let (a, left) ← compared fuel depth left
    moreBoth fuel depth a left

private def moreBoth : (fuel depth : Nat) → Written → Reads Written
  | 0, _, _, left => .error (unexpected left)
  | fuel + 1, depth, a, left => do
    let p := next left
    if p.token != .sign "&&" then return (a, left)
    let (b, left) ← compared fuel depth left.tail
    moreBoth fuel depth (.and p.place a b) left

private def compared : (fuel depth : Nat) → Reads Written
  | 0, _, left => .error (unexpected left)
  | fuel + 1, depth, left => do
    let (a, left) ← negated fuel depth left
    let p := next left
    if let some how := comparison p.token then
      let (value, left) ← literal left.tail
      return (.compare p.place how a value, left)
    if p.token == .word "in" then
      let (first, left) ← literal (← sign "[" left.tail)
      let (more, left) ← literals fuel left
      return (.among p.place a (first :: more), left)
    return (a, left)

private def negated : (fuel depth : Nat) → Reads Written
  | 0, _, left => .error (unexpected left)
  | fuel + 1, depth, left => do
    let p := next left
    if p.token != .sign "!" then
      let (a, left) ← atom fuel depth left
      methods fuel depth a left
    else match depth with
      | 0 => .error { code := "too_deep", place := p.place }
      | depth + 1 =>
        let (a, left) ← negated fuel depth left.tail
        return (.not p.place a, left)

private def methods : (fuel depth : Nat) → Written → Reads Written
  | 0, _, _, left => .error (unexpected left)
  | fuel + 1, depth, a, left => do
    if (next left).token != .sign "." then return (a, left)
    let left := left.tail
    let p := next left
    let walk (how : Walk) : Except Refusal (Written × List Placed) := do
      let ((_, item), left) ← newName (← sign "(" left.tail)
      let left ← sign "=>" left
      match depth with
      | 0 => .error { code := "too_deep", place := p.place }
      | depth + 1 =>
        let (body, left) ← either fuel depth left
        methods fuel (depth + 1) (.walk p.place how a item body) (← sign ")" left)
    match p.token with
    | .word "any" => walk .any
    | .word "all" => walk .all
    | .word "hasAnyBit" =>
      let left ← sign "(" left.tail
      match (next left).token with
      | .number mask => methods fuel depth (.bits p.place a mask) (← sign ")" left.tail)
      | _ => .error (unexpected left)
    | .word name => .error { code := "no_method", place := p.place, about := name }
    | _ => .error (unexpected left)

private def atom : (fuel depth : Nat) → Reads Written
  | 0, _, left => .error (unexpected left)
  | fuel + 1, depth, left => do
    let p := next left
    match p.token with
    | .word "true" => return (.const p.place true, left.tail)
    | .word "false" => return (.const p.place false, left.tail)
    | .word "unknown" => return (.unknown p.place, left.tail)
    | .word "fact" =>
      let left ← sign "(" left.tail
      match (next left).token with
      | .text name => return (.fact p.place name, ← sign ")" left.tail)
      | _ => .error (unexpected left)
    | .word name =>
      if reserved.contains name then .error (unexpected left)
      else return (.name p.place name, left.tail)
    | .sign "(" =>
      match depth with
      | 0 => .error { code := "too_deep", place := p.place }
      | depth + 1 =>
        let (a, left) ← either fuel depth left.tail
        return (a, ← sign ")" left)
    | _ => .error (unexpected left)

end

private def names : (fuel : Nat) → (inside : Nat) → Reads (List Named)
  | 0, _, left => .error (unexpected left)
  | fuel + 1, inside, left => do
    if (next left).token != .word "let" then return ([], left)
    let ((place, name), left) ← newName left.tail
    let (value, left) ← either inside maxDepth (← sign "=" left)
    let (more, left) ← names fuel inside (← sign ";" left)
    return (⟨place, name, value⟩ :: more, left)

def parse (source : String) : Except Refusal Program := do
  let left ← tokens source
  -- Eight rules at most for each level, and one step for each token of a chain.
  let fuel := 8 * (maxDepth + 1) + 2 * left.length
  let (names, left) ← names (left.length + 1) fuel left
  let (condition, left) ← either fuel maxDepth left
  if (next left).token != .finish then .error (unexpected left)
  return ⟨names, condition⟩

end CheckLanguage
