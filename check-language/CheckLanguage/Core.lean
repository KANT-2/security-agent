import CheckLanguage.Reading

/-! The core a check is turned into. It can name facts, and nothing in it reaches further: no
file, command, network, clock or random number. An expression carries its type, so one that
compares a number with a text cannot be written down, and evaluating never gets stuck (CHK-03). -/

namespace CheckLanguage

inductive Scalar where
  | bool
  | number
  | text
  deriving DecidableEq, Repr

/-- What a fact or a name holds: one value, or a list of them. -/
inductive Ty where
  | one (s : Scalar)
  | many (s : Scalar)
  deriving DecidableEq, Repr

@[reducible] def Scalar.denote : Scalar → Type
  | .bool => Bool
  | .number => Int
  | .text => String

@[reducible] def Ty.denote : Ty → Type
  | .one s => s.denote
  | .many s => List s.denote

abbrev Ty.condition : Ty := .one .bool

def Scalar.same : (s : Scalar) → s.denote → s.denote → Bool
  | .bool, a, b => a == b
  | .number, a, b => a == b
  | .text, a, b => a == b

/-- The facts of one snapshot by type and name. `none`: not read, or not of that type. -/
abbrev Facts := (t : Ty) → String → Option t.denote

/-- A name in scope, by how many names were bound after it. -/
inductive Var : List Ty → Ty → Type where
  | here : Var (t :: Γ) t
  | there (v : Var Γ t) : Var (u :: Γ) t

/-- What the names in scope hold. -/
inductive Env : List Ty → Type where
  | nil : Env []
  | cons (value : Reading t.denote) (rest : Env Γ) : Env (t :: Γ)

def Env.get : Env Γ → Var Γ t → Reading t.denote
  | .cons value _, .here => value
  | .cons _ rest, .there v => rest.get v

inductive Expr : List Ty → Ty → Type where
  | fact (name : String) : Expr Γ t
  | var (v : Var Γ t) : Expr Γ t
  | const (value : Bool) : Expr Γ .condition
  | unknown : Expr Γ .condition
  | not (a : Expr Γ .condition) : Expr Γ .condition
  | and (a b : Expr Γ .condition) : Expr Γ .condition
  | eq {s : Scalar} (a : Expr Γ (.one s)) (value : s.denote) : Expr Γ .condition
  | lt (a : Expr Γ (.one .number)) (value : Int) : Expr Γ .condition
  | bits (a : Expr Γ (.one .number)) (mask : Nat) : Expr Γ .condition
  | any {s : Scalar} (list : Expr Γ (.many s)) (body : Expr (.one s :: Γ) .condition) :
      Expr Γ .condition
  | bind (value : Expr Γ t) (body : Expr (t :: Γ) u) : Expr Γ u

/-- Whether a number has any bit of the mask, in two's complement. -/
def hasAnyBit (n : Int) (mask : Nat) : Bool :=
  match n with
  | .ofNat k => k &&& mask != 0
  | .negSucc k => k &&& mask != mask

/-- The value of an expression. It recurses on the expression alone, so it always ends, and it
is a function, so the same facts always give the same value (AGT-03). -/
def eval (facts : Facts) : Expr Γ t → Env Γ → Reading t.denote
  | .fact name, _ =>
    match facts t name with
    | some value => .known value
    | none => .unread [.fact name]
  | .var v, env => env.get v
  | .const value, _ => .known value
  | .unknown, _ => .unread [.check]
  | .not a, env => (eval facts a env).not
  | .and a b, env => (eval facts a env).and (eval facts b env)
  | .eq (s := s) a value, env => (eval facts a env).map (s.same · value)
  | .lt a value, env => (eval facts a env).map (fun n => decide (n < value))
  | .bits a mask, env => (eval facts a env).map (hasAnyBit · mask)
  | .any list body, env =>
    match eval facts list env with
    | .known items => .any (items.map fun item => eval facts body (.cons (.known item) env))
    | .unread why => .unread why
  | .bind value body, env => eval facts body (.cons (eval facts value env) env)

/-- The facts an expression names. -/
def Expr.facts : Expr Γ t → List String
  | .fact name => [name]
  | .var _ | .const _ | .unknown => []
  | .not a | .eq a _ | .lt a _ | .bits a _ => a.facts
  | .and a b | .any a b | .bind a b => a.facts ++ b.facts

def Expr.size : Expr Γ t → Nat
  | .fact _ | .var _ | .const _ | .unknown => 1
  | .not a | .eq a _ | .lt a _ | .bits a _ => a.size + 1
  | .and a b | .any a b | .bind a b => a.size + b.size + 1

/-- How deeply walks over lists are nested. A check that passed has at most one. -/
def Expr.walks : Expr Γ t → Nat
  | .fact _ | .var _ | .const _ | .unknown => 0
  | .not a | .eq a _ | .lt a _ | .bits a _ => a.walks
  | .and a b | .bind a b => max a.walks b.walks
  | .any a b => max a.walks (b.walks + 1)

/-- The steps `eval` takes, counted along the same path: one for each expression it visits. -/
def steps (facts : Facts) : Expr Γ t → Env Γ → Nat
  | .fact _, _ | .var _, _ | .const _, _ | .unknown, _ => 1
  | .not a, env | .eq a _, env | .lt a _, env | .bits a _, env => steps facts a env + 1
  | .and a b, env => steps facts a env + steps facts b env + 1
  | .any list body, env =>
    match eval facts list env with
    | .known items =>
      steps facts list env
        + (items.map fun item => steps facts body (.cons (.known item) env)).sum + 1
    | .unread _ => steps facts list env + 1
  | .bind value body, env =>
    steps facts value env + steps facts body (.cons (eval facts value env) env) + 1

/-- The largest number of expressions a check may hold once turned into the core. -/
def maxSize : Nat := 20000

/-- A check that passed: a condition with no names left open, within the limits. -/
structure Check where
  condition : Expr [] .condition
  small : condition.size ≤ maxSize
  flat : condition.walks ≤ 1

inductive Verdict where
  | vulnerable
  | ok
  | unknown (why : List Cause)

/-- The verdict of a check: its condition says what is vulnerable. -/
def judge (check : Check) (facts : Facts) : Verdict :=
  match eval facts check.condition .nil with
  | .known true => .vulnerable
  | .known false => .ok
  | .unread why => .unknown why

end CheckLanguage
