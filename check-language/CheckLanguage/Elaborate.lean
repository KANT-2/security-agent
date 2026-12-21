import CheckLanguage.Core
import CheckLanguage.Syntax

/-! Turns a check as written into the core, or says why it is refused. What an operator of the
written language means is what it is turned into here. -/

namespace CheckLanguage

/-- The shape of a fact in the catalog (CHK-06). -/
inductive Shape where
  | bool
  | number
  | text
  | choice (values : List String)
  /-- Distributions backport fixes, so comparing versions misleads: matching does it. -/
  | version
  deriving Repr

structure Entry where
  name : String
  shape : Shape
  many : Bool

def Shape.scalar : Shape → Option Scalar
  | .bool => some .bool
  | .number => some .number
  | .text | .choice _ => some .text
  | .version => none

/-- The only values something can have, when they are known. -/
abbrev Choices := Option (List String)

def Shape.choices : Shape → Choices
  | .choice values => some values
  | _ => none

/-- The names in scope, beside their types. -/
inductive Scope : List Ty → Type where
  | nil : Scope []
  | cons (name : String) (choices : Choices) (rest : Scope Γ) : Scope (t :: Γ)

/-- An expression with its type. `choices` are those of the value, or of each in a list. -/
structure Typed (Γ : List Ty) where
  ty : Ty
  choices : Choices
  expr : Expr Γ ty

def Scope.find : Scope Γ → String → Option ((t : Ty) × Choices × Var Γ t)
  | .nil, _ => none
  | .cons (t := t) name choices rest, wanted =>
    if name == wanted then some ⟨t, choices, .here⟩
    else (rest.find wanted).map fun ⟨t, choices, v⟩ => ⟨t, choices, .there v⟩

def Expr.or (a b : Expr Γ .condition) : Expr Γ .condition := .not (.and (.not a) (.not b))

/-- A value written in a check, as one the expression can have. -/
def fitted (place : Place) (choices : Choices) :
    (s : Scalar) → Literal → Except Refusal s.denote
  | .bool, .bool value => .ok value
  | .number, .number value => .ok value
  | .text, .text value =>
    match choices with
    | some values =>
      if values.contains value then .ok value
      else .error { code := "no_choice", place, about := (Literal.text value).shown }
    | none => .ok value
  | _, value => .error { code := "wrong_value", place, about := value.shown }

def asCondition (place : Place) : Typed Γ → Except Refusal (Expr Γ .condition)
  | ⟨ty, _, expr⟩ =>
    if h : ty = .condition then .ok (h ▸ expr) else .error { code := "no_condition", place }

def asNumber (place : Place) : Typed Γ → Except Refusal (Expr Γ (.one .number))
  | ⟨ty, _, expr⟩ =>
    if h : ty = .one .number then .ok (h ▸ expr) else .error { code := "no_number", place }

/-- `inside`: within the lambda of a walk, where another walk is refused. -/
def elaborate (catalog : List Entry) (inside : Bool) :
    Written → Scope Γ → Except Refusal (Typed Γ)
  | .fact place name, _ => do
    let some entry := catalog.find? (·.name == name)
      | throw { code := "no_fact", place, about := name }
    let some scalar := entry.shape.scalar
      | throw { code := "version", place, about := name }
    let ty : Ty := if entry.many then .many scalar else .one scalar
    return ⟨ty, entry.shape.choices, .fact name⟩
  | .name place name, scope => do
    let some ⟨_, choices, v⟩ := scope.find name
      | throw { code := "no_name", place, about := name }
    return ⟨_, choices, .var v⟩
  | .const _ value, _ => return ⟨_, none, .const value⟩
  | .unknown _, _ => return ⟨_, none, .unknown⟩
  | .not _ a, scope => do
    return ⟨_, none, .not (← asCondition a.place (← elaborate catalog inside a scope))⟩
  | .and _ a b, scope => do
    let a' ← asCondition a.place (← elaborate catalog inside a scope)
    let b' ← asCondition b.place (← elaborate catalog inside b scope)
    return ⟨_, none, .and a' b'⟩
  | .or _ a b, scope => do
    let a' ← asCondition a.place (← elaborate catalog inside a scope)
    let b' ← asCondition b.place (← elaborate catalog inside b scope)
    return ⟨_, none, a'.or b'⟩
  | .compare place how a value, scope => do
    let typed ← elaborate catalog inside a scope
    match how, typed, value with
    | .eq, ⟨.one s, choices, expr⟩, value =>
      return ⟨_, none, .eq expr (← fitted place choices s value)⟩
    | .ne, ⟨.one s, choices, expr⟩, value =>
      return ⟨_, none, .not (.eq expr (← fitted place choices s value))⟩
    | _, ⟨.many _, _, _⟩, _ => throw { code := "list", place }
    | how, typed, value =>
      let expr ← asNumber place typed
      let n ← fitted place none .number value
      -- The numbers are whole, so `a <= n` is `a < n + 1`.
      match how with
      | .lt => return ⟨_, none, .lt expr n⟩
      | .le => return ⟨_, none, .lt expr (n + 1)⟩
      | .gt => return ⟨_, none, .not (.lt expr (n + 1))⟩
      | _ => return ⟨_, none, .not (.lt expr n)⟩
  | .among place a values, scope => do
    match ← elaborate catalog inside a scope with
    | ⟨.many _, _, _⟩ => throw { code := "list", place }
    | ⟨.one s, choices, expr⟩ =>
      let fits ← values.mapM (fitted place choices s)
      -- The value is found once, then compared with each.
      let equal (value : s.denote) : Expr (.one s :: _) .condition := .eq (.var .here) value
      return ⟨_, none, .bind expr (fits.foldr (fun value rest => (equal value).or rest) (.const false))⟩
  | .walk place how list item body, scope => do
    if inside then throw { code := "nested_walk", place }
    if (scope.find item).isSome then throw { code := "taken", place, about := item }
    match ← elaborate catalog inside list scope with
    | ⟨.one _, _, _⟩ => throw { code := "no_list", place }
    | ⟨.many s, choices, listed⟩ =>
      let inner : Scope (.one s :: _) := .cons item choices scope
      let body' ← asCondition body.place (← elaborate catalog true body inner)
      match how with
      | .any => return ⟨_, none, .any listed body'⟩
      | .all => return ⟨_, none, .not (.any listed (.not body'))⟩
  | .bits place a mask, scope => do
    return ⟨_, none, .bits (← asNumber place (← elaborate catalog inside a scope)) mask⟩

/-- The names before the condition, one inside the other. -/
def withNames (catalog : List Entry) (condition : Written) :
    List Named → Scope Γ → Except Refusal (Expr Γ .condition)
  | [], scope => do asCondition condition.place (← elaborate catalog false condition scope)
  | named :: rest, scope => do
    if (scope.find named.name).isSome then
      throw { code := "taken", place := named.place, about := named.name }
    let value ← elaborate catalog false named.value scope
    let body ← withNames catalog condition rest (.cons (t := value.ty) named.name value.choices scope)
    return .bind value.expr body

/-- The longest check, in characters. -/
def maxLength : Nat := 4096

/-- Reads a check and holds it against the fact catalog. -/
def admit (catalog : List Entry) (source : String) : Except Refusal Check := do
  if source.length > maxLength then throw { code := "too_long" }
  let program ← parse source
  let condition ← withNames catalog program.condition program.names .nil
  if small : condition.size ≤ maxSize then
    if flat : condition.walks ≤ 1 then return ⟨condition, small, flat⟩
    else throw { code := "nested_walk" }
  else throw { code := "too_long" }

end CheckLanguage
